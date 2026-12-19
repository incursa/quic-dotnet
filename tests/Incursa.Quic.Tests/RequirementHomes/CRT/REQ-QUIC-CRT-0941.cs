// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0941
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0066")]
    [Requirement("REQ-QUIC-CRT-0941")]
    [Requirement("REQ-QUIC-CRT-0948")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void IndependentPaths()
    {
        QuicConnectionPathAmplificationState first = new(400, 200, false);
        QuicConnectionPathAmplificationState second = first;
        Assert.True(first.TryConsumeSendBudget(1000, out first));
        Assert.Equal(0UL, first.RemainingSendBudget);
        Assert.False(first.TryConsumeSendBudget(1, out first));
        Assert.Equal(1000UL, second.RemainingSendBudget);

        Assert.True(second.TryRegisterReceivedDatagramPayloadBytes(100, true, out second));
        Assert.Equal(1300UL, second.RemainingSendBudget);
        Assert.Equal(0UL, first.RemainingSendBudget);
        first = first.MarkAddressValidated();
        Assert.True(first.TryConsumeSendBudget(1, out first));
        Assert.Equal(new QuicConnectionPathAmplificationState(400, 1201, true), first.MarkAddressValidated());
        Assert.Equal(new QuicConnectionPathAmplificationState(500, 200, false), second);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0011")]
    [Requirement("REQ-QUIC-CRT-0066")]
    [Requirement("REQ-QUIC-CRT-0942")]
    [Requirement("REQ-QUIC-CRT-0943")]
    [Requirement("REQ-QUIC-CRT-0944")]
    [Requirement("REQ-QUIC-CRT-0945")]
    [Requirement("REQ-QUIC-CRT-0946")]
    [Requirement("REQ-QUIC-CRT-0948")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void BudgetSequences()
    {
        var random = new Random(942);
        int[] boundary = [int.MinValue, -1, 0, 1, 399, 400, 1199, 1200, 1201, int.MaxValue];
        for (int trial = 0; trial < 128; trial++)
        {
            QuicAntiAmplificationBudget budget = new();
            QuicConnectionPathAmplificationState path = default;
            ulong received = 0;
            ulong sent = 0;
            int validation = random.Next(129);
            for (int step = 0; step < 128; step++)
            {
                bool validated = step >= validation;
                if (step == validation || (validated && random.Next(5) == 0))
                {
                    budget.MarkAddressValidated();
                    path = path.MarkAddressValidated();
                }

                int length = random.Next(2) == 0 ? boundary[random.Next(boundary.Length)] : random.Next(-1, 65536);
                if (random.Next(2) == 0)
                {
                    bool unique = random.Next(2) == 0;
                    Assert.Equal(length >= 0, budget.TryRegisterReceivedDatagramPayloadBytes(length, unique));
                    Assert.Equal(length >= 0, path.TryRegisterReceivedDatagramPayloadBytes(length, unique, out path));
                    if (unique && length >= 0)
                    {
                        received += (ulong)length;
                    }
                }
                else
                {
                    bool accepted = length >= 0 && (ulong)length <= Remaining(received, sent, validated);
                    Assert.Equal(accepted, budget.CanSend(length));
                    Assert.Equal(accepted, path.CanSend(length));
                    Assert.Equal(accepted, budget.TryConsumeSendBudget(length));
                    Assert.Equal(accepted, path.TryConsumeSendBudget(length, out path));
                    if (accepted)
                    {
                        sent += (ulong)length;
                    }
                }

                Assert.Equal(new QuicConnectionPathAmplificationState(received, sent, validated), path);
                Assert.Equal(received, budget.ReceivedPayloadBytes);
                Assert.Equal(sent, budget.SentPayloadBytes);
                Assert.Equal(validated, budget.IsAddressValidated);
                Assert.Equal(Remaining(received, sent, validated), path.RemainingSendBudget);
                Assert.Equal(path.RemainingSendBudget, budget.RemainingSendBudget);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0066")]
    [Requirement("REQ-QUIC-CRT-0944")]
    [Requirement("REQ-QUIC-CRT-0945")]
    [Requirement("REQ-QUIC-CRT-0947")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void SaturatedTotals()
    {
        const ulong threshold = ulong.MaxValue / 3;
        foreach (ulong received in new[] { 0UL, threshold - 1, threshold, threshold + 1, ulong.MaxValue - 1, ulong.MaxValue })
        {
            QuicConnectionPathAmplificationState path = new(received, ulong.MaxValue - 2, false);
            ulong remaining = Remaining(received, path.SentPayloadBytes, false);
            Assert.Equal(remaining, path.RemainingSendBudget);
            Assert.False(path.TryConsumeSendBudget((int)remaining + 1, out var rejected));
            Assert.Equal(path, rejected);
            Assert.True(path.TryConsumeSendBudget((int)remaining, out var exact));
            Assert.Equal(0UL, exact.RemainingSendBudget);
            Assert.Equal(path.SentPayloadBytes + remaining, exact.SentPayloadBytes);
            Assert.True(path.TryRegisterReceivedDatagramPayloadBytes(int.MaxValue, true, out var enlarged));
            Assert.Equal((ulong)UInt128.Min(ulong.MaxValue, (UInt128)received + int.MaxValue), enlarged.ReceivedPayloadBytes);
            Assert.True(path.MarkAddressValidated().TryConsumeSendBudget(int.MaxValue, out var unrestricted));
            Assert.Equal(ulong.MaxValue, unrestricted.SentPayloadBytes);
            Assert.Equal(ulong.MaxValue, unrestricted.RemainingSendBudget);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0011")]
    [Requirement("REQ-QUIC-CRT-0949")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void TerminalSendPermission()
    {
        Assert.Equal(QuicConnectionSendingMode.Ordinary, QuicConnectionLifecycleState.GetSendingMode(QuicConnectionPhase.Establishing));
        Assert.Equal(QuicConnectionSendingMode.Ordinary, QuicConnectionLifecycleState.GetSendingMode(QuicConnectionPhase.Active));
        Assert.Equal(QuicConnectionSendingMode.CloseOnly, QuicConnectionLifecycleState.GetSendingMode(QuicConnectionPhase.Closing));
        Assert.Equal(QuicConnectionSendingMode.None, QuicConnectionLifecycleState.GetSendingMode(QuicConnectionPhase.Draining));
        Assert.Equal(QuicConnectionSendingMode.None, QuicConnectionLifecycleState.GetSendingMode(QuicConnectionPhase.Discarded));
        Assert.Throws<InvalidOperationException>(() => QuicConnectionLifecycleState.GetSendingMode((QuicConnectionPhase)(-1)));

        QuicConnectionLifecycleState lifecycle = new();
        Assert.True(lifecycle.CanSendPackets);
        Assert.True(lifecycle.TryEnterClosingState());
        Assert.False(lifecycle.CanSendPackets);
        Assert.False(lifecycle.TryEnterClosingState());
        Assert.True(lifecycle.TryEnterDrainingState());
        Assert.False(lifecycle.IsClosing);
        Assert.True(lifecycle.IsDraining);
        Assert.False(lifecycle.CanSendPackets);
        Assert.False(lifecycle.TryEnterClosingState());
        Assert.False(lifecycle.TryEnterDrainingState());
    }

    private static ulong Remaining(ulong received, ulong sent, bool validated)
    {
        if (validated)
        {
            return ulong.MaxValue;
        }

        UInt128 maximum = UInt128.Min(ulong.MaxValue, (UInt128)received * 3);
        return (ulong)(maximum - UInt128.Min(maximum, sent));
    }
}

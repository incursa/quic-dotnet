// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Support = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;
using RuntimeFactory = Incursa.Quic.Tests.QuicS13ApplicationSendDelayTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0396
{
    private static readonly QuicConnectionPathIdentity Candidate = new("203.0.113.123", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0396")]
    [Requirement("REQ-QUIC-CRT-0397")]
    [Requirement("RFC9000-S8-2-1-P5-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ProtectedChallenge()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var flight = runtime.SendRuntime.FlowController.CongestionControlState.BytesInFlightBytes;
        var result = Support.StartCandidatePath(runtime, Candidate, 30);
        var send = Support.AssertSinglePathChallengeDatagram(result, Candidate, runtime: runtime);
        Assert.False(QuicFrameCodec.TryParsePathChallengeFrame(send.Datagram.Span, out _, out _));
        Assert.Equal(1200, send.Datagram.Length);
        var candidate = runtime.CandidatePaths[Candidate];
        Assert.Equal(1200UL, candidate.AmplificationState.SentPayloadBytes);
        Assert.Equal(flight, runtime.SendRuntime.FlowController.CongestionControlState.BytesInFlightBytes);
        Assert.True(Support.TryOpenPathChallengePayload(runtime, send.Datagram.Span, out var challenge, out _, out _));
        Assert.True(candidate.Validation.ChallengePayload.Span.SequenceEqual(challenge.Data));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0398")]
    [Requirement("REQ-QUIC-CRT-0402")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Budget()
    {
        for (int overhead = 0; overhead <= 41; overhead++)
        {
            for (ulong received = 0; received <= 405; received++)
            {
                var budget = new QuicConnectionPathAmplificationState(received, 0, false);
                int actual = QuicConnectionRuntime.GetValidationPayloadLength(budget, 9, overhead);
                if (received >= 400)
                {
                    Assert.Equal(1200, actual + overhead);
                }
                else
                {
                    Assert.Equal(3 * received < (ulong)(9 + overhead) ? 0 : 9, actual);
                }
            }
        }

        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var blocked = Support.StartCandidatePath(runtime, Candidate, 30, receivedPayloadBytes: 3);
        Assert.Empty(blocked.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var candidate = runtime.CandidatePaths[Candidate];
        Assert.Equal(0UL, candidate.AmplificationState.SentPayloadBytes);
        Assert.Equal(0UL, candidate.Validation.ChallengeSendCount);
        Assert.True(candidate.Validation.ChallengePayload.IsEmpty);
        Assert.NotNull(candidate.Validation.ValidationDeadlineTicks);
        var resumed = Support.StartCandidatePath(runtime, Candidate, 31, receivedPayloadBytes: 397);
        Assert.Equal(1200, Support.AssertSinglePathChallengeDatagram(resumed, Candidate, runtime: runtime).Datagram.Length);
        candidate = runtime.CandidatePaths[Candidate];
        Assert.Equal(1200UL, candidate.AmplificationState.SentPayloadBytes);
        Assert.Equal(1UL, candidate.Validation.ChallengeSendCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0399")]
    [Requirement("REQ-QUIC-CRT-0400")]
    [Requirement("RFC9000-S8-2-1-P6-S1-R01")]
    [Requirement("RFC9000-S8-2-3-P2-S3-R01")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void SmallProbe()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var original = runtime.ActivePath!.Value.Identity;
        var result = Support.StartCandidatePath(runtime, Candidate, 30, receivedPayloadBytes: 64);
        var small = Support.AssertSinglePathChallengeDatagram(result, Candidate, false, runtime);
        Assert.InRange(small.Datagram.Length, 10, 192);
        byte[] initial = runtime.CandidatePaths[Candidate].Validation.ChallengePayload.ToArray();
        var follow = Support.ReceiveProtectedPathResponse(runtime, original, initial, 0x71, 31);
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        var pending = runtime.CandidatePaths[Candidate];
        Assert.True(pending.AmplificationState.IsAddressValidated);
        Assert.False(pending.Validation.IsValidated);
        var expanded = Support.AssertSinglePathChallengeDatagram(follow, Candidate, runtime: runtime);
        Assert.Equal(1200, expanded.Datagram.Length);
        Assert.False(pending.Validation.ChallengePayload.Span.SequenceEqual(initial));
        var duplicate = Support.ReceiveProtectedPathResponse(runtime, Candidate, initial, 0x72, 32);
        Assert.Empty(duplicate.Effects.OfType<QuicConnectionPromoteActivePathEffect>());
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        Assert.False(runtime.CandidatePaths[Candidate].Validation.IsValidated);
        var done = Support.ReceiveProtectedPathResponse(
            runtime, original, pending.Validation.ChallengePayload.Span, 0x73, 33);
        Assert.Single(done.Effects.OfType<QuicConnectionPromoteActivePathEffect>());
        Assert.Equal(Candidate, runtime.ActivePath!.Value.Identity);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0401")]
    [Requirement("REQ-QUIC-CRT-0403")]
    [Requirement("RFC9000-S8-2-1-P7-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Echo()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        Support.StartCandidatePath(runtime, Candidate, 30);
        var before = runtime.CandidatePaths[Candidate];
        byte[] data = Support.CreateChallengeData(27);
        var result = Support.ReceiveProtectedPathChallenge(runtime, Candidate, data, 0x62, 31);
        var send = Support.AssertSinglePathResponseDatagram(runtime, result, Candidate, data);
        Assert.Equal(1200, send.Datagram.Length);
        Assert.False(Support.TryOpenPathChallengePayload(runtime, send.Datagram.Span, out _, out _, out _));
        var after = runtime.CandidatePaths[Candidate];
        Assert.Equal(before.Validation, after.Validation);
        Assert.Equal(1200UL, after.AmplificationState.SentPayloadBytes - before.AmplificationState.SentPayloadBytes);
    }

    [Fact]
    [Requirement("RFC9000-S8-2-1-P3-S1-R01")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ProbeInterval()
    {
        using var runtime = RuntimeFactory.CreateConfirmedClientRuntimeWithValidatedActivePath();
        Support.StartCandidatePath(runtime, Candidate, 30);
        var pending = runtime.CandidatePaths[Candidate].Validation;
        var minimum = 3UL * QuicRttEstimator.DefaultInitialRttMicros
            + QuicMaxAckDelayPolicy.ToMicroseconds(runtime.TlsState.PeerTransportParameters?.MaxAckDelay);
        Assert.True(pending.Schedule!.Value.IntervalMicros >= minimum);
        Assert.True(pending.ValidationDeadlineTicks > 30);
    }

    [Fact]
    [Requirement("RFC9000-S8-2-2-P2-S3-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ViaActive()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var original = runtime.ActivePath!.Value.Identity;
        Support.StartCandidatePath(runtime, Candidate, 30);
        var pending = runtime.CandidatePaths[Candidate].Validation;
        var response = Support.ReceiveProtectedPathResponse(runtime, original, pending.ChallengePayload.Span, 0x60, 31);
        Assert.Equal(Candidate, Assert.Single(response.Effects.OfType<QuicConnectionPromoteActivePathEffect>()).PathIdentity);
        Assert.Equal(Candidate, runtime.ActivePath!.Value.Identity);
    }
}

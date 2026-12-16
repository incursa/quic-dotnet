// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicConnectionStreamStateTestHelpers;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0453
{
    private static void Open(QuicConnectionStreamState state, ulong id)
    {
        Assert.True(state.TryReceiveStreamDataBlockedFrame(new(id, 8), out var error));
        Assert.Equal(default, error);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0453")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void MaximumIndex()
    {
        const ulong limit = 1UL << 60;
        foreach (bool server in new[] { true, false })
        {
            var state = CreateState(server, incomingBidirectionalStreamLimit: limit, incomingUnidirectionalStreamLimit: limit);
            ulong first = server ? 0UL : 1UL;
            Open(state, first + 256);
            Assert.Equal(1, state.CapturePeerStreamCapacityStateSnapshot().MaterializedPeerStreams);

            ulong last = first + ((limit - 1) << 2);
            Open(state, last);
            Open(state, last + 2);
            var snapshot = state.CapturePeerStreamCapacityStateSnapshot();
            Assert.Equal(3, snapshot.MaterializedPeerStreams);
            Assert.Equal((long)limit, snapshot.TrackedBidirectional);
            Assert.Equal((long)limit, snapshot.TrackedUnidirectional);
            Assert.Equal((long)limit, snapshot.ReceiveOpenUnreleasedUnidirectional);
            Assert.Equal((long)limit, snapshot.SendOpenUnreleasedBidirectional);
            Assert.True(state.TryGetStreamSnapshot(first, out _));
            Assert.True(state.TryGetStreamSnapshot(last - 2, out _));
            Assert.Equal(5, state.CapturePeerStreamCapacityStateSnapshot().MaterializedPeerStreams);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0454")]
    [Requirement("RFC9000-S3-2-P6-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LowerLookup()
    {
        foreach (ulong first in new ulong[] { 0, 1, 2, 3 })
        {
            bool server = (first & 1) == 0;
            var sparse = CreateState(server);
            var sequential = CreateState(server);
            Open(sparse, first + 12);
            for (ulong id = first; id <= first + 12; id += 4)
            {
                Open(sequential, id);
                Assert.True(sparse.TryGetStreamSnapshot(id, out var actual));
                Assert.True(sequential.TryGetStreamSnapshot(id, out var expected));
                Assert.Equal(expected, actual);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0455")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Isolation()
    {
        foreach (ulong first in new ulong[] { 0, 1, 2, 3 })
        {
            var state = CreateState(isServer: (first & 1) == 0);
            Open(state, first + 8);
            Assert.False(state.TryGetStreamSnapshot(first ^ 1, out _));
            Assert.False(state.TryGetStreamSnapshot(first ^ 2, out _));
            Assert.False(state.TryGetStreamSnapshot(first + 12, out _));
            Assert.Equal(1, state.CapturePeerStreamCapacityStateSnapshot().MaterializedPeerStreams);
            Assert.Throws<InvalidOperationException>(() => state.TryApplyInitialIncomingStreamLimits(9, 9));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0456")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void OverLimit()
    {
        var state = CreateState();
        Open(state, 5);
        var before = state.CapturePeerStreamCapacityStateSnapshot();
        foreach (ulong invalid in new ulong[] { 17, 19, (1UL << 62) - 1 })
        {
            Assert.False(state.TryReceiveStreamDataBlockedFrame(new(invalid, 1), out var error));
            Assert.Equal(QuicTransportErrorCode.StreamLimitError, error);
            Assert.False(state.TryGetStreamSnapshot(invalid, out _));
            Assert.False(state.TryGetStreamSnapshot(9, out _));
            Assert.False(state.TryGetStreamSnapshot(3, out _));
            Assert.Equal(before, state.CapturePeerStreamCapacityStateSnapshot());
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0457")]
    [Requirement("REQ-QUIC-CRT-0459")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Permutation()
    {
        var random = new Random(457);
        foreach (ulong first in new ulong[] { 0, 1, 2, 3 })
        {
            const int count = 97;
            var state = CreateState((first & 1) == 0, incomingBidirectionalStreamLimit: count, incomingUnidirectionalStreamLimit: count);
            int[] indices = Enumerable.Range(0, count).ToArray();
            random.Shuffle(indices);
            int highest = -1;
            int records = 0;
            foreach (int index in indices)
            {
                ulong id = first + (ulong)index * 4;
                Open(state, id);
                highest = Math.Max(highest, index);
                Assert.True(state.TrySetStreamPriority(id, index + 1));
                var snapshot = state.CapturePeerStreamCapacityStateSnapshot();
                Assert.Equal(++records, snapshot.MaterializedPeerStreams);
                Assert.Equal(highest + 1L, snapshot.TrackedBidirectional + snapshot.TrackedUnidirectional);
            }

            random.Shuffle(indices);
            foreach (int index in indices)
            {
                ulong id = first + (ulong)index * 4;
                Open(state, id);
                Assert.True(state.TryGetStreamPriority(id, out var priority));
                Assert.Equal(index + 1, priority);
            }

            Assert.Equal(count, state.CapturePeerStreamCapacityStateSnapshot().MaterializedPeerStreams);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0458")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Capacity()
    {
        var state = CreateState();
        Open(state, 13);
        Open(state, 15);
        Assert.True(state.TryReceiveResetStreamFrame(new(3, 0, 0), out _, out _));
        Assert.True(state.TryAcknowledgeReset(3));
        Assert.True(state.TryPeekPeerStreamCapacityRelease(3, out var credit));
        Assert.True(state.TryCommitPeerStreamCapacityRelease(3, credit));
        Assert.True(state.TryReceiveResetStreamFrame(new(1, 0, 0), out _, out _));
        Assert.True(state.TryAcknowledgeReset(1));
        var snapshot = state.CapturePeerStreamCapacityStateSnapshot();
        Assert.Equal(4L, snapshot.TrackedBidirectional);
        Assert.Equal(4L, snapshot.TrackedUnidirectional);
        Assert.Equal(1, snapshot.ReleaseReportedUnidirectional);
        Assert.Equal(3L, snapshot.ReceiveOpenUnreleasedBidirectional);
        Assert.Equal(3L, snapshot.ReceiveOpenUnreleasedUnidirectional);
        Assert.Equal(4L, snapshot.SendOpenUnreleasedBidirectional);
        Assert.Equal(0L, snapshot.SendOpenUnreleasedUnidirectional);
        Assert.Equal(4, snapshot.MaterializedPeerStreams);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0460")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Credit()
    {
        var state = CreateState();
        Open(state, 9);
        Open(state, 11);
        Assert.True(state.TryApplyInitialReceiveLimits(100, 16, 17, 18));
        Assert.True(state.TryApplyPeerTransportParameterSendLimits(19, 20, 21));
        Assert.True(state.TryGetStreamSnapshot(1, out var bidi));
        Assert.Equal(17UL, bidi.ReceiveLimit);
        Assert.Equal(20UL, bidi.SendLimit);
        Assert.True(state.TryGetStreamSnapshot(3, out var uni));
        Assert.Equal(18UL, uni.ReceiveLimit);
        Assert.Equal(0UL, uni.SendLimit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0461")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LowerWrite()
    {
        var state = CreateState();
        Open(state, 13);
        Open(state, 15);
        Assert.Equal(QuicConnectionStreamWritePreparationStatus.Reserved,
            state.PrepareStreamWrite(1, 4, false, out var reservation, out _, out _, out _));
        Assert.Equal(0UL, reservation.WriteOffset);
        Assert.Equal(4UL, state.ConnectionUniqueBytesSent);
        Assert.Equal(QuicConnectionStreamWritePreparationStatus.NotWritable,
            state.PrepareStreamWrite(3, 1, false, out _, out _, out _, out _));
        Assert.True(state.TryRestoreSendState(reservation.SendStateBeforeWrite));
        Assert.Equal(0UL, state.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0462")]
    [Requirement("REQ-QUIC-RFC9000-S2P1-0014")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task InboundOrder()
    {
        using var runtime = QuicStreamLifecycleTestSupport.Create();
        foreach (ulong id in new ulong[] { 13, 1, 9, 5 })
        {
            QuicStreamLifecycleTestSupport.Receive(runtime, QuicStreamTestData.BuildStreamFrame(0x0A, id, [8]));
            var accepted = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal((long)id, accepted.Id);
            await QuicStreamLifecycleTestSupport.AssertNoDuplicate(runtime);
        }
    }
}

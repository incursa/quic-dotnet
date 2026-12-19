// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0927
{
    private const int InitialBlock = 4096;
    private const int NextBlock = 8192;
    private const int CoalescingThreshold = 1024;
    private const ulong Credit = 65536;
    private const ulong FirstStream = 1;
    private const ulong SecondStream = 5;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0927")]
    [Requirement("REQ-QUIC-CRT-0928")]
    [Requirement("REQ-QUIC-CRT-0929")]
    [Requirement("REQ-QUIC-CRT-0930")]
    [Requirement("REQ-QUIC-CRT-0931")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void CapacityBoundaries()
    {
        var random = new Random(927);
        int[] boundaries = [1, 17, 511, 1023, 1024, 1025, 2049, 4095, 4096, 4097, 8191, 8192, 8193];
        foreach (int length in boundaries.Concat(Enumerable.Range(0, 32).Select(_ => random.Next(1, NextBlock * 2))))
        {
            foreach (int prefix in new[] { 0, InitialBlock })
            {
                byte[] data = new byte[prefix + length];
                random.NextBytes(data);
                CheckCapacity(data, prefix, finOnData: false, finFirst: false);
                CheckCapacity(data, prefix, finOnData: true, finFirst: false);
                CheckCapacity(data, prefix, finOnData: false, finFirst: true);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0932")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DuplicateTailRetainsOnlyNewData()
    {
        const int overlap = 101;
        const int tail = 1025;
        var probe = new StorageProbe();
        byte[] data = new byte[InitialBlock + tail];
        new Random(932).NextBytes(data);
        probe.Put(FirstStream, 0, data[..InitialBlock]);
        probe.Put(FirstStream, InitialBlock - overlap, data[(InitialBlock - overlap)..], fin: true);
        var before = probe.State.CaptureReceiveRetentionSnapshot();

        probe.Put(FirstStream, InitialBlock - overlap, data[(InitialBlock - overlap)..], fin: true);
        Assert.Equal(before, probe.State.CaptureReceiveRetentionSnapshot());
        Assert.Equal(2, probe.Rents.Count);
        Assert.Equal(tail, probe.Rents[1].Requested);
        Assert.Equal(tail, probe.Rents[1].Logical);
        Assert.Equal(data.Length, before.BufferedBytes);
        Assert.Equal(probe.Rents.Sum(rent => rent.Retained), before.RetainedBufferBytes);
        probe.Drain(FirstStream, data, completed: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0934")]
    [Requirement("REQ-QUIC-CRT-0935")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OutOfOrderStreamIsRetainedUntilReset()
    {
        var probe = new StorageProbe();
        byte[] sparse = new byte[1025];
        byte[] other = [1, 2, 3, 4, 5];
        probe.Put(FirstStream, InitialBlock, sparse);
        probe.Put(SecondStream, 0, other, fin: true);
        Assert.Equal(2, probe.Rents.Count);
        Assert.Equal(InitialBlock, probe.Rents[0].Requested);
        var both = new QuicReceiveRetentionSnapshot(
            2, probe.Rents.Sum(rent => rent.Retained), sparse.Length + other.Length, 2);
        Assert.Equal(both, probe.State.CaptureReceiveRetentionSnapshot());
        Assert.False(probe.State.TryReadStreamData(
            FirstStream, new byte[1], out int written, out bool completed, out _, out _, out var error));
        Assert.Equal(default, error);
        Assert.Equal(0, written);
        Assert.False(completed);
        Assert.False(probe.State.TryReceiveResetStreamFrame(
            new QuicResetStreamFrame(FirstStream, 42, InitialBlock), out _, out error));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.Equal(both, probe.State.CaptureReceiveRetentionSnapshot());
        Assert.True(probe.State.TryReceiveResetStreamFrame(
            new QuicResetStreamFrame(FirstStream, 42, (ulong)(InitialBlock + sparse.Length)), out _, out error));
        Assert.Equal(default, error);
        Assert.Equal(
            new QuicReceiveRetentionSnapshot(1, probe.Rents[1].Retained, other.Length, 1),
            probe.State.CaptureReceiveRetentionSnapshot());
        probe.Drain(SecondStream, other, completed: true);
    }

    private static void CheckCapacity(byte[] data, int prefix, bool finOnData, bool finFirst)
    {
        var probe = new StorageProbe();
        if (prefix != 0)
        {
            probe.Put(FirstStream, 0, data[..prefix]);
        }

        if (finFirst)
        {
            probe.Put(FirstStream, (ulong)data.Length, [], fin: true);
        }

        probe.Put(FirstStream, (ulong)prefix, data[prefix..], finOnData);
        int length = data.Length - prefix;
        int block = prefix == 0 ? InitialBlock : NextBlock;
        bool terminal = finOnData || finFirst;
        int expected = terminal || length < CoalescingThreshold ? length : Math.Max(block, length);
        Assert.Equal(prefix == 0 ? 1 : 2, probe.Rents.Count);
        var last = probe.Rents[^1];
        Assert.Equal(length, last.Logical);
        Assert.Equal(expected, last.Requested);
        Assert.True(last.Retained >= expected);
        Assert.Equal(
            new QuicReceiveRetentionSnapshot(probe.Rents.Count, probe.Rents.Sum(rent => rent.Retained), data.Length, 1),
            probe.State.CaptureReceiveRetentionSnapshot());
        probe.Drain(FirstStream, data, terminal);
    }

    private sealed class StorageProbe : IQuicBufferCopyOperationObserver
    {
        internal QuicConnectionStreamState State { get; } = new(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, 8, 8, 8, 8, Credit, Credit, Credit, Credit, Credit, Credit));

        internal List<(int Logical, int Requested, int Retained)> Rents { get; } = [];

        internal StorageProbe() => State.ConfigureBufferCopyOperationObserver(this);

        internal void Put(ulong stream, ulong offset, byte[] data, bool fin = false)
        {
            var bytes = QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0f : (byte)0x0e, stream, data, offset);
            Assert.True(QuicStreamParser.TryParseStreamFrame(bytes, out var frame));
            Assert.True(State.TryReceiveStreamFrame(frame, out var error));
            Assert.Equal(default, error);
        }

        internal void Drain(ulong stream, byte[] expected, bool completed)
        {
            byte[] bytes = new byte[expected.Length];
            Assert.True(State.TryReadStreamData(stream, bytes, out int written, out bool ended, out _, out _, out var error));
            Assert.Equal(default, error);
            Assert.Equal(expected.Length, written);
            Assert.Equal(completed, ended);
            Assert.Equal(expected, bytes);
            Assert.Equal(default, State.CaptureReceiveRetentionSnapshot());
        }

        public QuicBufferCopyLifetimeToken ObserveBufferCopy(
            QuicBufferCopyPath path, QuicBufferCopyOperation operation, QuicBufferCopyDecisionBoundary decisionBoundary,
            long? joinOperationSequence, int logicalBytes, int copiedBytes, int sourceSegmentCount,
            int requestedCapacityBytes, int retainedCapacityBytes, bool trackTerminalRelease)
        {
            Rents.Add((logicalBytes, requestedCapacityBytes, retainedCapacityBytes));
            return default;
        }

        public void ObserveBufferRelease(in QuicBufferCopyLifetimeToken token, QuicBufferReleaseReason reason, int releasedCapacityBytes)
        {
            // Returning the default lifetime token declines release tracking.
        }
    }
}

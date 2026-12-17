// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using AppPackets = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;
using Paths = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0728
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static readonly QuicConnectionPathIdentity Candidate = new("203.0.113.123", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0728")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Promotion()
    {
        using var test = await Pair.Start();
        test.Move(true);
        Assert.Equal(Candidate, test.Path);
        test.CheckWaiting();
        await test.FinishBoth();
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0729")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Fallback()
    {
        using var test = await Pair.Start();
        test.Move(false);
        Assert.Equal(test.Original, test.Path);
        await test.FinishBoth();
        Assert.All(test.Finals, frame => Assert.Equal(test.Original, frame.Path));
        Assert.Equal(2, test.Finals.Count);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0730")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Separate()
    {
        foreach (bool promote in new[] { false, true })
        {
            using var test = await Pair.Start();
            test.Move(promote);
            test.Total(300);
            test.Grant(4);
            await test.Second.WaitAsync(Limit);
            Assert.False(test.First.IsCompleted);
            Assert.False(test.State(0).HasFinalSize);
            Assert.Equal(149UL, test.State(4).FinalSize);
            test.Grant(0);
            await test.First.WaitAsync(Limit);
            test.CheckBytes(300);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0731")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Connection()
    {
        using var test = await Pair.Start();
        test.Move(true);
        test.Grant(0);
        test.Grant(4);
        test.CheckWaiting();
        test.Total(249);
        await test.Second.WaitAsync(Limit);
        Assert.False(test.First.IsCompleted);
        test.CheckBytes(249);
        test.Total(300);
        await test.First.WaitAsync(Limit);
        test.CheckBytes(300);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0732")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Late()
    {
        using var test = await Pair.Start();
        test.Move(true);
        ulong flight = test.Runtime.SendRuntime.CapturePathRecoverySnapshot().BytesInFlightBytes;
        test.Ack(test.OldFirst);
        test.Ack(test.OldFirst);
        Assert.Equal(flight, test.Runtime.SendRuntime.CapturePathRecoverySnapshot().BytesInFlightBytes);
        test.CheckWaiting();
        await test.FinishBoth();
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0733")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        foreach (bool promote in new[] { false, true })
        {
            using var test = await Pair.Start();
            test.CancelFirst();
            test.Move(promote);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => test.First.WaitAsync(Limit));
            test.Total(300);
            test.Grant(0);
            test.Grant(4);
            await test.Second.WaitAsync(Limit);
            Assert.False(test.State(0).HasFinalSize);
            Assert.Equal(149UL, test.State(4).FinalSize);
            Assert.Equal(4UL, Assert.Single(test.Finals).Stream);
            test.CheckBytes(249);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0734")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Finish()
    {
        using var test = await Pair.Start();
        test.Move(true);
        await test.FinishBoth();
        Assert.Equal(2, test.Finals.Count);
        foreach (var id in new[] { 0UL, 4UL })
        {
            var final = Assert.Single(test.Finals, item => item.Stream == id);
            Assert.Equal(Candidate, final.Path);
            Assert.Equal(100UL, final.Offset);
            Assert.Equal(Pair.Tail(id), final.Data);
            Assert.Equal(100UL + (ulong)final.Data.Length, test.State(id).FinalSize);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0735")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Close()
    {
        foreach (bool local in new[] { true, false })
        {
            using var test = await Pair.Start();
            _ = local
                ? QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(test.Runtime, 500)
                : QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(test.Runtime, 500);
            foreach (var write in new[] { test.First, test.Second })
            {
                var error = await Assert.ThrowsAsync<QuicException>(() => write.WaitAsync(Limit));
                Assert.Equal(QuicError.TransportError, error.QuicError);
                Assert.Equal(local ? 0 : 10, error.TransportErrorCode);
            }

            Assert.Empty(test.Finals);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0736")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Delivery()
    {
        using var test = await Pair.Start();
        test.Move(true);
        test.Ack(test.OldFirst);
        test.Ack(test.OldSecond);
        await test.FinishBoth();
        var left = Assert.Single(test.Finals, f => f.Stream == 0);
        var right = Assert.Single(test.Finals, f => f.Stream == 4);
        Assert.NotEqual(left.Number, right.Number);
        test.Ack(left.Number);
        Assert.Equal(QuicStreamSendState.DataRecvd, test.State(0).SendState);
        Assert.Equal(QuicStreamSendState.DataSent, test.State(4).SendState);
        test.Ack(right.Number);
        Assert.Equal(QuicStreamSendState.DataRecvd, test.State(4).SendState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0737")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Orders()
    {
        var random = new Random(728);
        for (int i = 0; i < 32; i++)
        {
            using var test = await Pair.Start();
            test.Move((i & 1) != 0);
            Action[] operations =
            [
                () => test.Total(300), () => test.Grant(4), () => test.Grant(0),
                () => test.Ack(test.OldFirst), () => test.Ack(test.OldSecond),
                () => test.Total(232), () => test.Grant(0),
            ];
            foreach (var step in operations.OrderBy(_ => random.Next()))
            {
                step();
                test.CheckBytes(test.State(0).UniqueBytesSent + test.State(4).UniqueBytesSent);
            }

            await Task.WhenAll(test.First, test.Second).WaitAsync(Limit);
            test.CheckBytes(300);
            Assert.Equal(151UL, test.State(0).FinalSize);
            Assert.Equal(149UL, test.State(4).FinalSize);
        }
    }

    private sealed record Final(ulong Stream, ulong Offset, ulong Number, QuicConnectionPathIdentity Path, byte[] Data);

    private sealed class Pair : IDisposable
    {
        private readonly CancellationTokenSource firstStop = new();
        private long now = 100;
        private ulong peerNumber = 200;

        private Pair()
        {
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: 200, localBidirectionalSendLimit: 100);
            Original = Path;
            Runtime.SetLocalApiEventDispatcher(input =>
            {
                Runtime.Transition(input, 20);
                return true;
            });
        }

        internal QuicConnectionRuntime Runtime { get; }
        internal QuicConnectionPathIdentity Original { get; }
        internal QuicConnectionPathIdentity Path => Runtime.ActivePath!.Value.Identity;
        internal QuicConnectionStreamState Streams => Runtime.StreamRegistry.Bookkeeping;
        internal ulong OldFirst { get; private set; }
        internal ulong OldSecond { get; private set; }
        internal Task First { get; private set; } = Task.CompletedTask;
        internal Task Second { get; private set; } = Task.CompletedTask;
        internal List<Final> Finals { get; } = [];

        internal static async Task<Pair> Start()
        {
            var pair = new Pair();
            try
            {
                pair.OldFirst = await pair.Prefix(0);
                pair.OldSecond = await pair.Prefix(4);
                pair.First = pair.Runtime.WriteFinalStreamAsync(0, Tail(0), pair.firstStop.Token).AsTask();
                pair.Second = pair.Runtime.WriteFinalStreamAsync(4, Tail(4)).AsTask();
                pair.CheckWaiting();
                Paths.StartCandidatePath(pair.Runtime, Candidate, 30);
                Assert.True(pair.Runtime.CandidatePaths.ContainsKey(Candidate));
                return pair;
            }
            catch
            {
                pair.Dispose();
                throw;
            }
        }

        internal static byte[] Tail(ulong id)
            => Enumerable.Repeat((byte)(id + 13), id == 0 ? 51 : 49).ToArray();

        private async Task<ulong> Prefix(ulong id)
        {
            Assert.True(Streams.TryOpenLocalStream(true, out var stream, out _));
            Assert.Equal(id, stream.Value);
            await Runtime.WriteStreamAsync(id, new byte[100]).AsTask().WaitAsync(Limit);
            return Assert.Single(Runtime.SendRuntime.SentPackets.Values, packet => packet.StreamId == id).PacketNumber;
        }

        internal void Move(bool promote)
        {
            Capture(promote
                ? QuicPathMigrationRecoveryTestSupport.ValidatePath(Runtime, Candidate, 40)
                : Runtime.Transition(new QuicConnectionPathValidationFailedEvent(40, Candidate, true), 40));
            Assert.Equal(promote ? Candidate : Original, Path);
            Assert.Null(Runtime.TerminalState);
        }

        internal void Grant(ulong id)
            => Capture(Receive(Runtime, Credit(id, id == 0 ? 151UL : 149UL), now++));

        internal void Total(ulong amount)
            => Capture(Receive(Runtime, QuicFrameTestData.BuildMaxDataFrame(new(amount)), now++));

        internal void Ack(ulong number)
        {
            Capture(AppPackets.ReceiveOneRttAckOnly(Runtime, now++, peerNumber, number));
            peerNumber += 10;
            Assert.Null(Runtime.TerminalState);
        }

        internal void CancelFirst() => firstStop.Cancel();

        internal async Task FinishBoth()
        {
            Total(300);
            Grant(0);
            Grant(4);
            await Task.WhenAll(First, Second).WaitAsync(Limit);
            CheckBytes(300);
        }

        internal void CheckWaiting()
        {
            Assert.False(First.IsCompleted);
            Assert.False(Second.IsCompleted);
            CheckBytes(200);
        }

        internal void CheckBytes(ulong expected)
        {
            Assert.Equal(expected, Streams.ConnectionAccountedBytesSent);
            Assert.Equal(expected, Streams.ConnectionUniqueBytesSent);
            Assert.Null(Runtime.TerminalState);
        }

        internal QuicConnectionStreamSnapshot State(ulong stream)
        {
            Assert.True(Streams.TryGetStreamSnapshot(stream, out var result));
            return result;
        }

        private void Capture(QuicConnectionTransitionResult result)
        {
            foreach (var send in result.Effects.OfType<QuicConnectionSendDatagramEffect>())
            {
                ReadOnlySpan<byte> data = AppPackets.OpenOutgoingApplicationPayload(Runtime, send);
                while (!data.IsEmpty)
                {
                    if (QuicFrameCodec.TryConsumeAckFrame(data, out int used)
                        || QuicFrameCodec.TryParsePaddingFrame(data, out used))
                    {
                        data = data[used..];
                        continue;
                    }

                    if (!QuicStreamParser.TryParseStreamFrame(data, out var frame))
                    {
                        break;
                    }

                    if (frame.IsFin)
                    {
                        ulong number = AppPackets.FindTrackedPacket(Runtime, send.Datagram).Key.PacketNumber;
                        Finals.Add(new(frame.StreamId.Value, frame.Offset, number, send.PathIdentity, frame.StreamData.ToArray()));
                    }

                    data = data[frame.ConsumedLength..];
                }
            }
        }

        public void Dispose()
        {
            firstStop.Dispose();
            Runtime.Dispose();
        }
    }
}

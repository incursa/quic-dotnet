// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using Batch = Incursa.Quic.QuicApplicationSendBatchEvidence;
using Stage = Incursa.Quic.QuicAdaptiveRuntimeStage1EvidenceAccumulator;
using Unified = Incursa.Quic.QuicAdaptiveRuntimeUnifiedEpochEvidenceAccumulator;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0746
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static readonly QuicAdaptiveRuntimeStage1PolicySnapshot Policy =
        QuicAdaptiveRuntimeStage1ConfiguredPolicy.Create(
            null, QuicApplicationSendTurnObservationMode.ObserveOnly,
            null, QuicApplicationSendBatchObservationMode.ObserveOnly,
            null, QuicQueuedSendBurstObservationMode.ObserveOnly,
            null, QuicOversizedWriteAdmissionObservationMode.ObserveOnly);
    private static readonly Batch Sample = new Batch() with { Decision = Policy.ApplicationSendBatchFormation };

    [Fact]
    [Requirement("REQ-QUIC-CRT-0746")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task StageOne()
    {
        var stage = new Stage(Policy);
        await WhileHeld(StageGate(stage), () =>
        {
            Assert.False(stage.TryPublish(default(QuicApplicationSendTurnEvidence)));
            Assert.False(stage.TryPublish(Sample));
            Assert.False(stage.TryPublish(default(QuicQueuedSendBurstEvidence)));
            Assert.False(stage.TryPublish(default(QuicOversizedWriteAdmissionEvidence)));
        });
        Assert.Equal(4, stage.OmittedObservations);
        Assert.True(stage.TryPublish(Sample));
        Assert.Equal(1UL, stage.CaptureEpoch(1, 0, 1).ApplicationSendBatchFormation.EventCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0747")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Unified()
    {
        var collector = new Unified(Policy, new Recorder());
        await WhileHeld(OuterGate(collector), () =>
        {
            Assert.False(collector.TryPublish(Sample));
            Assert.False(collector.TryPublish(default(QuicActorServiceObservation)));
            Assert.False(collector.TryPublish(default(QuicBufferCopyObservation)));
            Assert.False(Seal(collector, 1));
        });
        Assert.Equal(4, collector.OmittedObservations);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0748")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Packets()
    {
        var stage = new Stage(Policy);
        var unified = new Unified(Policy, new Recorder());
        await WhileHeld(StageGate(stage), () => Send(stage));
        await WhileHeld(OuterGate(unified), () => Send(unified));
        await WhileHeld(OuterGate(unified), () => Send(null));
        Assert.Equal(1, stage.OmittedObservations);
        Assert.Equal(1, unified.OmittedObservations);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0749")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Loss()
    {
        var collector = new Unified(Policy, new Recorder());
        await WhileHeld(OuterGate(collector), () =>
            Parallel.For(0, 64, _ => Assert.False(collector.TryPublish(Sample))));
        Assert.True(collector.TryPublish(Sample));
        Assert.Equal(64, collector.OmittedObservations);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0750")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Incomplete()
    {
        var sink = new Recorder();
        var collector = new Unified(Policy, sink);
        Assert.True(collector.TryPublish(Sample));
        await WhileHeld(OuterGate(collector), () => Assert.False(collector.TryPublish(Sample)));
        Assert.False(Seal(collector, 0));
        Assert.False(Seal(collector, 1));
        Assert.False(Seal(collector, 1));
        Assert.Equal(1UL, Assert.Single(sink.Unavailable));
        Assert.Empty(sink.Exported);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0751")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Recovery()
    {
        var sink = new Recorder();
        var collector = new Unified(Policy, sink);
        Assert.True(collector.TryPublish(Sample));
        await WhileHeld(OuterGate(collector), () => Assert.False(collector.TryPublish(Sample)));
        Assert.False(Seal(collector, 1));
        Assert.True(collector.TryPublish(Sample));
        Assert.True(Seal(collector, 2));
        var result = Assert.Single(sink.Exported);
        Assert.Equal(2UL, result.ConnectionEpochSequence);
        Assert.Equal(1UL, result.Stage1.ApplicationSendBatchFormation.EventCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0752")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Exporter()
    {
        var sink = new Recorder();
        var collector = new Unified(Policy, sink);
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        sink.OnPublish = () =>
        {
            Assert.False(Monitor.IsEntered(OuterGate(collector)));
            entered.Set();
            Assert.True(release.Wait(Limit));
        };
        Task<bool> owner = Task.Run(() => Seal(collector, 1));
        try
        {
            Assert.True(entered.Wait(Limit));
            Assert.True(collector.TryPublish(Sample));
        }
        finally
        {
            release.Set();
        }

        Assert.True(await owner.WaitAsync(Limit));
        sink.OnPublish = null;
        Assert.True(Seal(collector, 2));
        Assert.Equal(1UL, sink.Exported[1].Stage1.ApplicationSendBatchFormation.EventCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0753")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Sequence()
    {
        var sink = new Recorder();
        var collector = new Unified(Policy, sink);
        sink.OnPublish = () =>
        {
            Assert.True(collector.TryPublish(Sample));
            Assert.False(Seal(collector, 2));
        };
        Assert.True(Seal(collector, 1));
        sink.OnPublish = null;
        Assert.True(Seal(collector, 2));
        Assert.Equal(2, sink.Exported.Count);
        Assert.Equal(1UL, sink.Exported[1].Stage1.ApplicationSendBatchFormation.EventCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0754")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Fault()
    {
        var sink = new Recorder { OnPublish = () => throw new InvalidOperationException() };
        var collector = new Unified(Policy, sink);
        Assert.Throws<InvalidOperationException>(() => Seal(collector, 1));
        sink.OnPublish = null;
        Assert.False(Seal(collector, 1));
        Assert.True(Seal(collector, 2));
        Assert.Equal(2UL, Assert.Single(sink.Exported).ConnectionEpochSequence);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0755")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Interleavings()
    {
        var collector = new Unified(Policy, new Recorder());
        var random = new Random(755);
        long accepted = 0;
        for (int i = 0; i < 64; i++)
        {
            if (random.Next(2) == 0)
            {
                await WhileHeld(OuterGate(collector), () => Assert.False(collector.TryPublish(Sample)));
            }
            else
            {
                Assert.True(collector.TryPublish(Sample));
                accepted++;
            }
        }

        Assert.Equal(64, accepted + collector.OmittedObservations);
    }

    private static Task WhileHeld(object gate, Action action)
    {
        lock (gate)
        {
            var worker = Task.Run(action);
            Assert.True(SpinWait.SpinUntil(() => worker.IsCompleted, Limit));
            return worker;
        }
    }

    private static void Send(IQuicApplicationSendBatchEvidenceSink? sink)
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 4096, localBidirectionalSendLimit: 4096);
        if (sink is not null)
        {
            runtime.ConfigureAdaptiveRuntimePolicy(new QuicClientConnectionOptions
            {
                ApplicationSendBatchObservationMode = QuicApplicationSendBatchObservationMode.ObserveOnly,
                ApplicationSendBatchEvidenceSink = sink,
            });
        }

        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var key, out _));
        var entries = new Queue<QuicConnectionStreamActionEvent>();
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            entries.Enqueue(new(20, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
            return true;
        });
        byte[] bytes = [3, 6, 9, 12];
        var write = runtime.WriteStreamAsync(key.Value, bytes, CancellationToken.None);
        var posted = Assert.Single(entries);
        runtime.TransitionStreamWrite(posted.RequestId, posted.ActionKind,
            posted.StreamId!.Value, posted.StreamData, posted.StreamDataSuffix, 20);
        const QuicConnectionTimerKind name = QuicConnectionTimerKind.ApplicationSendDelay;
        long due = Assert.IsType<long>(runtime.TimerState.GetDueTicks(name));
        var result = runtime.Transition(
            new QuicConnectionTimerExpiredEvent(due, name, runtime.TimerState.GetGeneration(name)), due);
        Assert.True(write.IsCompletedSuccessfully);
        var send = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        ReadOnlySpan<byte> payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, send);
        while (QuicFrameCodec.TryConsumeAckFrame(payload, out int used) || QuicFrameCodec.TryParsePaddingFrame(payload, out used))
        {
            payload = payload[used..];
        }

        Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
        Assert.Equal(bytes, frame.StreamData.ToArray());
        Assert.False(frame.IsFin);
    }

    private static bool Seal(Unified collector, ulong epoch)
        => collector.TryPublish(
            new QuicAdaptiveRuntimeConnectionObservation() with
            {
                ConnectionEpochSequence = epoch,
                EpochStartTicks = 10,
                EpochEndTicks = 20,
                ActiveDurationMicros = 1,
            },
            new QuicReceiveCreditPolicySnapshot() with { EpochSequence = epoch },
            new QuicAdaptiveRuntimePostServiceBoundary() with { ConnectionEpochSequence = epoch, EpochEndTicks = 20 });

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "sync")]
    private static extern ref object StageGate(Stage stage);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "gate")]
    private static extern ref object OuterGate(Unified collector);

    private sealed class Recorder : IQuicAdaptiveRuntimeUnifiedEpochEvidenceSink
    {
        internal Action? OnPublish { get; set; }
        internal List<ulong> Unavailable { get; } = [];
        internal List<QuicAdaptiveRuntimeUnifiedEpochEvidence> Exported { get; } = [];

        public bool TryPublish(in QuicAdaptiveRuntimeUnifiedEpochEvidence evidence)
        {
            OnPublish?.Invoke();
            Exported.Add(evidence);
            return true;
        }

        public void ReportUnavailable(ulong epochSequence) => Unavailable.Add(epochSequence);
    }
}

// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;

namespace Incursa.Quic.Tests;

public sealed class QuicApplicationSendSchedulerTests
{
    [Fact]
    public void SelectQueuedApplicationSendPlanFragmentsRawStreamDataWithoutBatchingLaterWrites()
    {
        PendingApplicationSendRequest rawWrite = new(
            Sequence: 0,
            StreamId: 4,
            Priority: 0,
            StreamPayload: Enumerable.Range(0, 96).Select(static value => (byte)value).ToArray(),
            StreamPayloadLength: 96,
            ContainsRawStreamData: true,
            StreamOffset: 17,
            IsFinal: true);
        PendingApplicationSendRequest encodedWrite = CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 8);

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            [rawWrite, encodedWrite],
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 40),
            out QuicStreamFrame frame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Fragment, plan.Kind);
        Assert.Equal(1, plan.SelectedWriteCount);
        Assert.InRange(plan.FragmentDataLength, 1, 95);
        Assert.Equal(4UL, frame.StreamId.Value);
        Assert.Equal(17UL, frame.Offset);
        Assert.True(frame.IsFin);
        Assert.Equal(96, frame.StreamDataLength);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_SelectsNoWorkWhenBudgetIsZero()
    {
        PendingApplicationSendRequest[] queuedWrites = [CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 16)];

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrites,
            QuicQueuedApplicationSendBudget.Blocked(QuicSendPolicyBlockedReason.CongestionLimited),
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.None, plan.Kind);
        Assert.Equal(0, plan.SelectedWriteCount);
        Assert.Equal(QuicSendPolicyBlockedReason.CongestionLimited, plan.BlockedReason);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_SelectsPayloadBoundedBatch()
    {
        PendingApplicationSendRequest first = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8);
        PendingApplicationSendRequest second = CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 8);
        PendingApplicationSendRequest third = CreateQueuedWrite(sequence: 2, streamId: 12, dataLength: 8);
        PendingApplicationSendRequest[] queuedWrites = [first, second, third];
        int maximumPayloadBytes = first.StreamPayloadLength + second.StreamPayloadLength;

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrites,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maximumPayloadBytes),
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Batch, plan.Kind);
        Assert.Equal(2, plan.SelectedWriteCount);
        Assert.True(plan.HasMoreQueuedData);
        Assert.Equal([4UL, 8UL], queuedWrites[..plan.SelectedWriteCount].Select(write => write.StreamId));
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_FragmentsOversizedQueuedWriteWithoutDrainingIt()
    {
        PendingApplicationSendRequest queuedWrite = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 96);

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            [queuedWrite],
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 40),
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Fragment, plan.Kind);
        Assert.Equal(1, plan.SelectedWriteCount);
        Assert.InRange(plan.FragmentDataLength, 1, 95);
        Assert.True(plan.HasMoreQueuedData);
        Assert.Equal(4UL, plan.FirstStreamId);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_ReturnsParsedFirstStreamFrameView()
    {
        PendingApplicationSendRequest queuedWrite = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 96);

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrite,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 40),
            out QuicStreamFrame firstStreamFrame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Fragment, plan.Kind);
        Assert.Equal(4UL, firstStreamFrame.StreamId.Value);
        Assert.Equal(96, firstStreamFrame.StreamDataLength);
        Assert.Equal(firstStreamFrame.StreamId.Value, plan.FirstStreamId);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_PreservesPriorityAndSequenceOrderProvidedByQueue()
    {
        QuicApplicationSendQueue queue = new();
        byte[] lowPriorityPayload = CreateQueuedWritePayload(streamId: 4, dataLength: 4);
        byte[] firstHighPriorityPayload = CreateQueuedWritePayload(streamId: 8, dataLength: 4);
        byte[] secondHighPriorityPayload = CreateQueuedWritePayload(streamId: 12, dataLength: 4);
        queue.Enqueue(4, priority: 0, lowPriorityPayload, lowPriorityPayload.Length);
        queue.Enqueue(8, priority: 5, firstHighPriorityPayload, firstHighPriorityPayload.Length);
        queue.Enqueue(12, priority: 5, secondHighPriorityPayload, secondHighPriorityPayload.Length);

        PendingApplicationSendRequest[] sortedQueuedWrites = queue.RentSortedQueuedWrites(out int queuedWriteCount);
        try
        {
            QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
                sortedQueuedWrites.AsSpan(0, queuedWriteCount),
                QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 64),
                out Exception? exception);

            Assert.Null(exception);
            Assert.Equal(QuicApplicationSendPlanKind.Batch, plan.Kind);
            Assert.Equal(3, plan.SelectedWriteCount);
            Assert.Equal([8UL, 12UL, 4UL], sortedQueuedWrites.AsSpan(0, plan.SelectedWriteCount).ToArray().Select(write => write.StreamId));
            Assert.Equal([5, 5, 0], sortedQueuedWrites.AsSpan(0, plan.SelectedWriteCount).ToArray().Select(write => write.Priority));
            Assert.Equal([1L, 2L, 0L], sortedQueuedWrites.AsSpan(0, plan.SelectedWriteCount).ToArray().Select(write => write.Sequence));
        }
        finally
        {
            QuicApplicationSendQueue.ReturnRentedQueuedWrites(sortedQueuedWrites);
        }
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_ReportsMoreWorkWhenQueueIsNotDrained()
    {
        PendingApplicationSendRequest first = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 4);
        PendingApplicationSendRequest second = CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 4);
        PendingApplicationSendRequest third = CreateQueuedWrite(sequence: 2, streamId: 12, dataLength: 4);
        PendingApplicationSendRequest[] queuedWrites = [first, second, third];
        int maximumPayloadBytes = first.StreamPayloadLength + second.StreamPayloadLength;

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrites,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maximumPayloadBytes),
            out Exception? exception);

        Assert.Null(exception);
        Assert.True(plan.HasMoreQueuedData);
        Assert.Equal(2, plan.SelectedWriteCount);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_SelectsStandaloneFinAsASingleWrite()
    {
        PendingApplicationSendRequest queuedWrite = CreateQueuedWrite(
            sequence: 0,
            streamId: 4,
            dataLength: 0,
            fin: true);

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrite,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 32),
            out QuicStreamFrame frame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.SingleWrite, plan.Kind);
        Assert.Equal(1, plan.SelectedWriteCount);
        Assert.Equal(0, plan.FragmentDataLength);
        Assert.False(plan.HasMoreQueuedData);
        Assert.Equal(0, frame.StreamDataLength);
        Assert.True(frame.IsFin);
    }

    [Fact]
    public void SelectQueuedApplicationSendPlan_DefersStandaloneFinWhenBudgetCannotFitItsHeader()
    {
        PendingApplicationSendRequest queuedWrite = CreateQueuedWrite(
            sequence: 0,
            streamId: 400,
            dataLength: 0,
            fin: true);

        QuicApplicationSendPlan plan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            queuedWrite,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(maxPayloadBytes: 1),
            out QuicStreamFrame frame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.None, plan.Kind);
        Assert.Equal(QuicSendPolicyBlockedReason.InvalidPayloadBudget, plan.BlockedReason);
        Assert.Equal(0, frame.StreamDataLength);
        Assert.True(frame.IsFin);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1034")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoSelectionWithoutEligibleWork()
    {
        var writes = new[] { CreateQueuedWrite(0, 4, 12), CreateQueuedWrite(1, 8, 4) };
        var original = writes.ToArray();
        var planner = new RecordingTurnPlanner(selectedWriteIndex: 1);
        var mode = QuicApplicationSendBatchPolicyMode.SingleEligible;
        var blocked = QuicQueuedApplicationSendBudget.Blocked(QuicSendPolicyBlockedReason.CongestionLimited);
        var plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner, writes, blocked, mode, out _, out var exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlan.None(blocked.BlockedReason, mode), plan);
        Assert.Equal(original, writes);
        Assert.Equal(0, planner.SelectionCount);

        plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner, [], QuicQueuedApplicationSendBudget.AllowSingleDatagram(64), mode, out _, out exception);
        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlan.None(QuicSendPolicyBlockedReason.NoQueuedApplicationData, mode), plan);
        Assert.Equal(0, planner.SelectionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1042")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void InvalidModePrecedesSelection()
    {
        var writes = new[] { CreateQueuedWrite(0, 4, 1), CreateQueuedWrite(1, 8, 8) };
        var original = writes.ToArray();
        var planner = new RecordingTurnPlanner(selectedWriteIndex: 1);
        var mode = (QuicApplicationSendBatchPolicyMode)byte.MaxValue;

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
                planner, writes, QuicQueuedApplicationSendBudget.AllowSingleDatagram(64), mode, out _, out _));
        Assert.Equal(0, planner.SelectionCount);
        Assert.Equal(original, writes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1035")]
    [Requirement("REQ-QUIC-CRT-1036")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void BurstLimitPrecedesPlanner()
    {
        var planner = new RecordingTurnPlanner(selectedWriteIndex: 0);
        var eligible = new QuicApplicationSendTurnContext(5, 2, 3, QuicQueuedApplicationSendBudget.Allowed(4, 4096));
        var blocked = QuicQueuedApplicationSendBudget.Blocked(QuicSendPolicyBlockedReason.CongestionLimited);
        foreach (var end in new[]
        {
            eligible with { RemainingQueuedWriteCount = 0 },
            eligible with { Budget = blocked },
            eligible with { FlushedDatagramCount = 4 },
            eligible with { FlushedDatagramCount = 5 },
        })
        {
            Assert.False(QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(planner, end));
            Assert.False(QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(null, end));
        }

        Assert.Equal(0, planner.ContinuationCount);
        Assert.True(QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(planner, eligible));
        Assert.Equal(1, planner.ContinuationCount);
        Assert.Equal(0, planner.SelectionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1033")]
    [Requirement("REQ-QUIC-CRT-1034")]
    [Requirement("REQ-QUIC-CRT-1041")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TurnDispatchFollowsTheScheduler()
    {
        foreach (var mode in Enum.GetValues<QuicApplicationSendBatchPolicyMode>())
        {
            foreach (int size in new[] { 0, 1, 63, 64, 127 })
            {
                var writes = new[] { CreateQueuedWrite(0, 4, size, fin: true), CreateQueuedWrite(1, 8, 2) };
                for (int limit = 0; limit <= writes[0].StreamPayloadLength + writes[1].StreamPayloadLength + 1; limit++)
                {
                    var budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(limit);
                    var expected = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
                        writes, budget, mode, out _, out var expectedError);
                    foreach (var planner in new[] { null, QuicCurrentApplicationSendTurnPlanner.Instance })
                    {
                        var plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
                            planner, writes, budget, mode, out _, out var actualError);
                        Assert.Equal(expected, plan);
                        Assert.Equal(expectedError?.GetType(), actualError?.GetType());
                    }
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1037")]
    [Requirement("REQ-QUIC-CRT-1038")]
    [Requirement("REQ-QUIC-CRT-1039")]
    [Requirement("REQ-QUIC-CRT-1040")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void GeneratedTurnSelections()
    {
        var random = new Random(1039);
        foreach (var mode in Enum.GetValues<QuicApplicationSendBatchPolicyMode>())
        {
            for (int count = 1; count <= 16; count++)
            {
                var queue = Enumerable.Range(0, count)
                    .Select(n => CreateQueuedWrite(n, (ulong)random.Next(1, 6) * 4, 1))
                    .ToArray();
                foreach (int index in Enumerable.Range(-1, count + 2).Append(int.MinValue).Append(int.MaxValue))
                {
                    var snapshot = queue.ToArray();
                    var plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
                        new RecordingTurnPlanner(index), snapshot, QuicQueuedApplicationSendBudget.AllowSingleDatagram(128),
                        mode, out _, out var error);

                    if (index < 0 || index >= count || queue.Take(index).Any(w => w.StreamId == queue[index].StreamId))
                    {
                        Assert.IsType<InvalidOperationException>(error);
                        Assert.Equal(QuicApplicationSendPlan.None(QuicSendPolicyBlockedReason.InvalidQueuedApplicationSend, mode), plan);
                        Assert.Equal(queue, snapshot);
                    }
                    else
                    {
                        Assert.Null(error);
                        Assert.Equal(queue[index].StreamId, plan.FirstStreamId);
                        Assert.Equal(queue.Where((_, i) => i != index).Prepend(queue[index]), snapshot);
                    }
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1033")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void CurrentTurnPlannerMatchesStaticScheduler()
    {
        PendingApplicationSendRequest[] directWrites =
        [
            CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8),
            CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 8),
        ];
        PendingApplicationSendRequest[] plannedWrites = [.. directWrites];
        QuicQueuedApplicationSendBudget budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(
            directWrites.Sum(static write => write.StreamPayloadLength));
        QuicApplicationSendTurnContext context = new(
            InitialQueuedWriteCount: directWrites.Length,
            RemainingQueuedWriteCount: directWrites.Length,
            FlushedDatagramCount: 0,
            budget);

        QuicApplicationSendPlan directPlan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
            directWrites,
            budget,
            out QuicStreamFrame directFrame,
            out Exception? directException);
        IQuicApplicationSendTurnPlanner planner = QuicCurrentApplicationSendTurnPlanner.Instance;
        QuicApplicationSendPlan plannedPlan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner,
            plannedWrites,
            budget,
            out QuicStreamFrame plannedFrame,
            out Exception? plannedException);

        Assert.Null(directException);
        Assert.Null(plannedException);
        Assert.Equal(directPlan, plannedPlan);
        Assert.Equal(directFrame.StreamId, plannedFrame.StreamId);
        Assert.Equal(directFrame.Offset, plannedFrame.Offset);
        Assert.Equal(directFrame.StreamDataLength, plannedFrame.StreamDataLength);
        Assert.Equal(directFrame.IsFin, plannedFrame.IsFin);
        Assert.True(QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(planner, context));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1039")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void AlternateTurnPlannerCanReorderOnlyItsQueueSnapshot()
    {
        PendingApplicationSendRequest first = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8);
        PendingApplicationSendRequest second = CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 8);
        PendingApplicationSendRequest[] authoritativeOrder = [first, second];
        PendingApplicationSendRequest[] planningSnapshot = [.. authoritativeOrder];
        QuicQueuedApplicationSendBudget budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(
            first.StreamPayloadLength + second.StreamPayloadLength);
        QuicApplicationSendTurnContext context = new(2, 2, 0, budget);
        RecordingTurnPlanner planner = new(selectedWriteIndex: 1);

        QuicApplicationSendPlan plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner,
            planningSnapshot,
            budget,
            out QuicStreamFrame firstFrame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Batch, plan.Kind);
        Assert.Equal(8UL, firstFrame.StreamId.Value);
        Assert.Equal([8UL, 4UL], planningSnapshot.Select(static write => write.StreamId));
        Assert.Equal([4UL, 8UL], authoritativeOrder.Select(static write => write.StreamId));
        Assert.Equal(1, planner.SelectionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1041")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void AlternateTurnPlannerSelectionStillUsesRuntimeFragmentationRules()
    {
        PendingApplicationSendRequest first = CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8);
        PendingApplicationSendRequest oversized = CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 64);
        PendingApplicationSendRequest[] authoritativeOrder = [first, oversized];
        PendingApplicationSendRequest[] planningSnapshot = [.. authoritativeOrder];
        QuicQueuedApplicationSendBudget budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(
            first.StreamPayloadLength + 12);
        QuicApplicationSendTurnContext context = new(2, 2, 0, budget);
        RecordingTurnPlanner planner = new(selectedWriteIndex: 1);

        QuicApplicationSendPlan plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner,
            planningSnapshot,
            budget,
            out QuicStreamFrame firstFrame,
            out Exception? exception);

        Assert.Null(exception);
        Assert.Equal(QuicApplicationSendPlanKind.Fragment, plan.Kind);
        Assert.Equal(1, plan.SelectedWriteCount);
        Assert.Equal(8UL, firstFrame.StreamId.Value);
        Assert.InRange(plan.FragmentDataLength, 1, firstFrame.StreamDataLength - 1);
        Assert.Equal([4UL, 8UL], authoritativeOrder.Select(static write => write.StreamId));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1037")]
    [Requirement("REQ-QUIC-CRT-1040")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void AlternateTurnPlannerRejectsSelectionOutsideTheQueueSnapshot()
    {
        PendingApplicationSendRequest[] planningSnapshot =
        [
            CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8),
        ];
        QuicQueuedApplicationSendBudget budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(64);
        QuicApplicationSendTurnContext context = new(1, 1, 0, budget);
        RecordingTurnPlanner planner = new(selectedWriteIndex: 1);

        QuicApplicationSendPlan plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner,
            planningSnapshot,
            budget,
            out _,
            out Exception? exception);

        Assert.Equal(QuicApplicationSendPlanKind.None, plan.Kind);
        Assert.Equal(QuicSendPolicyBlockedReason.InvalidQueuedApplicationSend, plan.BlockedReason);
        Assert.IsType<InvalidOperationException>(exception);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1038")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void AlternateTurnPlannerCannotOvertakeAnEarlierWriteOnTheSameStream()
    {
        PendingApplicationSendRequest[] planningSnapshot =
        [
            CreateQueuedWrite(sequence: 0, streamId: 4, dataLength: 8),
            CreateQueuedWrite(sequence: 1, streamId: 8, dataLength: 8),
            CreateQueuedWrite(sequence: 2, streamId: 4, dataLength: 8),
        ];
        PendingApplicationSendRequest[] originalOrder = [.. planningSnapshot];
        QuicQueuedApplicationSendBudget budget = QuicQueuedApplicationSendBudget.AllowSingleDatagram(128);
        RecordingTurnPlanner planner = new(selectedWriteIndex: 2);

        QuicApplicationSendPlan plan = QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
            planner,
            planningSnapshot,
            budget,
            out _,
            out Exception? exception);

        Assert.Equal(QuicApplicationSendPlanKind.None, plan.Kind);
        Assert.Equal(QuicSendPolicyBlockedReason.InvalidQueuedApplicationSend, plan.BlockedReason);
        Assert.IsType<InvalidOperationException>(exception);
        Assert.Equal(originalOrder, planningSnapshot);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1036")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void AlternateTurnPlannerCanStopBeforeRuntimeBudgetIsExhausted()
    {
        QuicApplicationSendTurnContext context = new(4, 3, 1, QuicQueuedApplicationSendBudget.Allowed(4, 4096));
        RecordingTurnPlanner planner = new(selectedWriteIndex: 0, shouldScheduleNext: false);

        Assert.False(QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(planner, context));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1032")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void RuntimeRetainsTheInjectedConnectionLocalTurnPlanner()
    {
        RecordingTurnPlanner planner = new(selectedWriteIndex: 0);

        using QuicConnectionRuntime runtime = new(
            QuicConnectionStreamStateTestHelpers.CreateState(),
            applicationSendTurnPlanner: planner);

        Assert.Same(planner, runtime.ApplicationSendTurnPlanner);
    }

    [Fact]
    public void ForcedConservativeTurnPolicyUsesTheCurrentPlannerAndCanOnlyBeConfiguredOnce()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());

        runtime.ConfigureApplicationSendTurnPolicyMode(QuicApplicationSendTurnPolicyMode.Conservative);

        Assert.Equal(QuicApplicationSendTurnPolicyMode.Conservative, runtime.ApplicationSendTurnPolicyMode);
        Assert.Same(QuicCurrentApplicationSendTurnPlanner.Instance, runtime.ApplicationSendTurnPlanner);
        Assert.Throws<InvalidOperationException>(
            () => runtime.ConfigureApplicationSendTurnPolicyMode(QuicApplicationSendTurnPolicyMode.LegacyCurrent));
    }

    [Fact]
    public void ForcedLegacyTurnPolicyPreservesTheNullPlannerFastPath()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());

        runtime.ConfigureApplicationSendTurnPolicyMode(QuicApplicationSendTurnPolicyMode.LegacyCurrent);

        Assert.Equal(QuicApplicationSendTurnPolicyMode.LegacyCurrent, runtime.ApplicationSendTurnPolicyMode);
        Assert.Null(runtime.ApplicationSendTurnPlanner);
    }

    [Fact]
    public void AdaptiveRuntimeOptionsApplyTheForcedTurnPolicyBeforeTraffic()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicClientConnectionOptions options = new()
        {
            ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.Conservative,
        };

        runtime.ConfigureAdaptiveRuntimePolicy(options);

        Assert.Equal(QuicApplicationSendTurnPolicyMode.Conservative, runtime.ApplicationSendTurnPolicyMode);
        Assert.Same(QuicCurrentApplicationSendTurnPlanner.Instance, runtime.ApplicationSendTurnPlanner);
    }

    [Fact]
    public void ForcedTurnPolicyPublishesImmutableConstructionProvenance()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        RecordingApplicationSendTurnPolicyProvenanceSink sink = new();
        QuicClientConnectionOptions options = new()
        {
            ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.Conservative,
            ApplicationSendTurnPolicyProvenanceSink = sink,
        };

        runtime.ConfigureAdaptiveRuntimePolicy(options);

        QuicApplicationSendTurnPolicyProvenance provenance = Assert.Single(sink.Provenance);
        Assert.Equal(QuicApplicationSendTurnPolicyProvenance.CurrentSchemaVersion, provenance.SchemaVersion);
        Assert.Equal(QuicApplicationSendTurnPolicyProvenance.CurrentAxisId, provenance.AxisId);
        Assert.Equal(QuicApplicationSendTurnPolicyProvenance.CurrentRuleVersion, provenance.RuleVersion);
        Assert.Equal(QuicApplicationSendTurnPolicyMode.Conservative, provenance.AppliedPolicy);
    }

    [Fact]
    public void TurnPolicyProvenanceRequiresAForcedTurnPolicy()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicClientConnectionOptions options = new()
        {
            ApplicationSendTurnPolicyProvenanceSink = new RecordingApplicationSendTurnPolicyProvenanceSink(),
        };

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));
    }

    [Fact]
    public void AdaptiveRuntimeShadowKeepsTheForcedTurnTreatmentDistinctFromTheShadowRecommendation()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicClientConnectionOptions options = new()
        {
            AdaptiveRuntimeShadowEnabled = true,
            ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.Conservative,
        };

        runtime.ConfigureAdaptiveRuntimePolicy(options);

        Assert.Equal(
            QuicApplicationSendTurnPolicyMode.Conservative,
            runtime.ApplicationSendTurnPolicyMode);
        Assert.Same(
            QuicCurrentApplicationSendTurnPlanner.Instance,
            runtime.ApplicationSendTurnPlanner);
    }

    [Fact]
    public void ForcedTurnPolicyCannotReplaceAnInjectedPlanner()
    {
        RecordingTurnPlanner planner = new(selectedWriteIndex: 0);
        using QuicConnectionRuntime runtime = new(
            QuicConnectionStreamStateTestHelpers.CreateState(),
            applicationSendTurnPlanner: planner);

        Assert.Throws<InvalidOperationException>(
            () => runtime.ConfigureApplicationSendTurnPolicyMode(QuicApplicationSendTurnPolicyMode.Conservative));
        Assert.Same(planner, runtime.ApplicationSendTurnPlanner);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1032")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ListenerFactoryCreatesDistinctTurnPlannersPerConnection()
    {
        int factoryCallCount = 0;
        using QuicListenerHost listenerHost = new(
            new IPEndPoint(IPAddress.Loopback, 0),
            [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions()),
            listenBacklog: 1,
            applicationSendTurnPlannerFactory: () =>
            {
                factoryCallCount++;
                return new RecordingTurnPlanner(selectedWriteIndex: 0);
            });

        using QuicConnectionRuntime firstRuntime = listenerHost.CreateRuntime(new QuicServerConnectionOptions());
        using QuicConnectionRuntime secondRuntime = listenerHost.CreateRuntime(new QuicServerConnectionOptions());

        Assert.Equal(2, factoryCallCount);
        Assert.IsType<RecordingTurnPlanner>(firstRuntime.ApplicationSendTurnPlanner);
        Assert.IsType<RecordingTurnPlanner>(secondRuntime.ApplicationSendTurnPlanner);
        Assert.NotSame(firstRuntime.ApplicationSendTurnPlanner, secondRuntime.ApplicationSendTurnPlanner);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("REQ-QUIC-CRT-0173")]
    [Requirement("REQ-QUIC-CRT-0175")]
    [Requirement("REQ-QUIC-CRT-0950")]
    [Requirement("REQ-QUIC-CRT-0952")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void SendTurnObservationMatrix(bool server, bool creditShadow)
    {
        QuicApplicationSendTurnPolicyMode?[] policies =
            [null, QuicApplicationSendTurnPolicyMode.LegacyCurrent, QuicApplicationSendTurnPolicyMode.Conservative];
        foreach (QuicApplicationSendTurnPolicyMode? policy in policies)
        {
            foreach (QuicApplicationSendTurnObservationMode observation in Enum.GetValues<QuicApplicationSendTurnObservationMode>())
            {
                using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
                QuicConnectionOptions options = server ? new QuicServerConnectionOptions() : new QuicClientConnectionOptions();
                RecordingApplicationSendTurnPolicyProvenanceSink provenance = new();
                options.ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent;
                options.AdaptiveRuntimeShadowEnabled = creditShadow;
                options.ForcedApplicationSendTurnPolicyMode = policy;
                options.ApplicationSendTurnPolicyProvenanceSink = policy.HasValue ? provenance : null;
                options.ApplicationSendTurnObservationMode = observation;
                options.ApplicationSendTurnEvidenceSink =
                    observation == QuicApplicationSendTurnObservationMode.Disabled ? null : new TurnEvidenceSink();

                runtime.ConfigureAdaptiveRuntimePolicy(options);

                Assert.Equal(observation, runtime.ApplicationSendTurnObservationMode);
                AssertTurnPlanner(runtime, policy ?? QuicApplicationSendTurnPolicyMode.LegacyCurrent);
                if (policy.HasValue)
                {
                    Assert.Equal(policy.Value, Assert.Single(provenance.Provenance).AppliedPolicy);
                }
                else
                {
                    Assert.Empty(provenance.Provenance);
                }
            }
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("REQ-QUIC-CRT-0173")]
    [Requirement("REQ-QUIC-CRT-0953")]
    [Requirement("REQ-QUIC-CRT-0954")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RejectedTurnConfigurationCanRetry(bool injectPlanner, bool creditShadow)
    {
        RecordingTurnPlanner? planner = injectPlanner ? new(selectedWriteIndex: 0) : null;
        using QuicConnectionRuntime runtime = new(
            QuicConnectionStreamStateTestHelpers.CreateState(),
            applicationSendTurnPlanner: planner);
        RecordingApplicationSendTurnPolicyProvenanceSink provenance = new();
        QuicClientConnectionOptions options = new()
        {
            ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent,
            AdaptiveRuntimeShadowEnabled = creditShadow,
            ForcedApplicationSendTurnPolicyMode = injectPlanner
                ? QuicApplicationSendTurnPolicyMode.Conservative
                : (QuicApplicationSendTurnPolicyMode)int.MaxValue,
            ApplicationSendTurnPolicyProvenanceSink = provenance,
        };

        if (injectPlanner)
        {
            Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));
        }
        else
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));
        }

        Assert.Same(planner, runtime.ApplicationSendTurnPlanner);
        Assert.Empty(provenance.Provenance);
        options.ForcedApplicationSendTurnPolicyMode = null;
        options.ApplicationSendTurnPolicyProvenanceSink = null;
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        Assert.Same(planner, runtime.ApplicationSendTurnPlanner);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0958")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MissingForceDoesNotConsumeCreditMode(bool creditShadow)
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        RecordingApplicationSendTurnPolicyProvenanceSink provenance = new();
        QuicServerConnectionOptions options = new()
        {
            AdaptiveRuntimeShadowEnabled = creditShadow,
            ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent,
            ApplicationSendTurnPolicyProvenanceSink = provenance,
        };

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));

        Assert.Empty(provenance.Provenance);
        options.ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.LegacyCurrent;
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        Assert.Equal(QuicApplicationSendTurnPolicyMode.LegacyCurrent, Assert.Single(provenance.Provenance).AppliedPolicy);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0955")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RepeatedForcePreservesProvenance(bool conservative)
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        RecordingApplicationSendTurnPolicyProvenanceSink provenance = new();
        QuicApplicationSendTurnPolicyMode first = conservative
            ? QuicApplicationSendTurnPolicyMode.Conservative
            : QuicApplicationSendTurnPolicyMode.LegacyCurrent;
        QuicClientConnectionOptions options = new()
        {
            ForcedApplicationSendTurnPolicyMode = first,
            ApplicationSendTurnPolicyProvenanceSink = provenance,
        };
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        options.ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent;
        options.ForcedApplicationSendTurnPolicyMode = conservative
            ? QuicApplicationSendTurnPolicyMode.LegacyCurrent
            : QuicApplicationSendTurnPolicyMode.Conservative;

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));

        AssertTurnPlanner(runtime, first);
        Assert.Equal(first, Assert.Single(provenance.Provenance).AppliedPolicy);
        runtime.ConfigureReceiveCreditPolicyMode(QuicReceiveCreditPolicyMode.LegacyCurrent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0959")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RepeatedObserverPreservesConfiguration()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicClientConnectionOptions options = new()
        {
            ApplicationSendTurnObservationMode = QuicApplicationSendTurnObservationMode.ObserveOnly,
            ApplicationSendTurnEvidenceSink = new TurnEvidenceSink(),
        };
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        RecordingApplicationSendTurnPolicyProvenanceSink provenance = new();
        options.ApplicationSendTurnObservationMode = QuicApplicationSendTurnObservationMode.Shadow;
        options.ApplicationSendTurnEvidenceSink = new TurnEvidenceSink();
        options.ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent;
        options.ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.Conservative;
        options.ApplicationSendTurnPolicyProvenanceSink = provenance;

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));

        Assert.Equal(QuicApplicationSendTurnObservationMode.ObserveOnly, runtime.ApplicationSendTurnObservationMode);
        AssertTurnPlanner(runtime, QuicApplicationSendTurnPolicyMode.LegacyCurrent);
        Assert.Empty(provenance.Provenance);
        runtime.ConfigureReceiveCreditPolicyMode(QuicReceiveCreditPolicyMode.LegacyCurrent);
    }

    [Theory]
    [InlineData((int)QuicApplicationSendTurnObservationMode.Disabled)]
    [InlineData((int)QuicApplicationSendTurnObservationMode.ObserveOnly)]
    [InlineData((int)QuicApplicationSendTurnObservationMode.Shadow)]
    [Requirement("REQ-QUIC-CRT-0956")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TurnSinkMatrix(int mode)
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicApplicationSendTurnObservationMode observation = (QuicApplicationSendTurnObservationMode)mode;
        bool enabled = observation != QuicApplicationSendTurnObservationMode.Disabled;
        QuicServerConnectionOptions options = new()
        {
            ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent,
            ApplicationSendTurnObservationMode = observation,
            ApplicationSendTurnEvidenceSink = enabled ? null : new TurnEvidenceSink(),
        };

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));

        options.ApplicationSendTurnEvidenceSink = enabled ? new TurnEvidenceSink() : null;
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        Assert.Equal(observation, runtime.ApplicationSendTurnObservationMode);
    }

    [Theory]
    [InlineData((int)QuicReceiveCreditPolicyMode.Immediate)]
    [InlineData((int)QuicReceiveCreditPolicyMode.ReadDominantBatch)]
    [Requirement("REQ-QUIC-CRT-0957")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ConflictingCreditSelection(int creditMode)
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState());
        QuicClientConnectionOptions options = new()
        {
            ForcedReceiveCreditPolicyMode = (QuicReceiveCreditPolicyMode)creditMode,
            ForcedApplicationSendTurnPolicyMode = QuicApplicationSendTurnPolicyMode.Conservative,
        };

        Assert.Throws<InvalidOperationException>(() => runtime.ConfigureAdaptiveRuntimePolicy(options));

        AssertTurnPlanner(runtime, QuicApplicationSendTurnPolicyMode.LegacyCurrent);
        options.ForcedReceiveCreditPolicyMode = QuicReceiveCreditPolicyMode.LegacyCurrent;
        runtime.ConfigureAdaptiveRuntimePolicy(options);
        AssertTurnPlanner(runtime, QuicApplicationSendTurnPolicyMode.Conservative);
    }

    private static void AssertTurnPlanner(QuicConnectionRuntime runtime, QuicApplicationSendTurnPolicyMode mode)
    {
        Assert.Equal(mode, runtime.ApplicationSendTurnPolicyMode);
        if (mode == QuicApplicationSendTurnPolicyMode.Conservative)
        {
            Assert.Same(QuicCurrentApplicationSendTurnPlanner.Instance, runtime.ApplicationSendTurnPlanner);
        }
        else
        {
            Assert.Null(runtime.ApplicationSendTurnPlanner);
        }
    }

    private sealed class TurnEvidenceSink : IQuicApplicationSendTurnEvidenceSink
    {
        public bool TryPublish(in QuicApplicationSendTurnEvidence evidence) => true;
    }

    private static PendingApplicationSendRequest CreateQueuedWrite(
        long sequence,
        ulong streamId,
        int dataLength,
        bool fin = false)
    {
        byte[] streamPayload = CreateQueuedWritePayload(streamId, dataLength, fin);
        return new PendingApplicationSendRequest(
            sequence,
            streamId,
            Priority: 0,
            streamPayload,
            streamPayload.Length);
    }

    private static byte[] CreateQueuedWritePayload(ulong streamId, int dataLength, bool fin = false)
    {
        byte[] streamData = Enumerable.Range(0, dataLength).Select(value => (byte)value).ToArray();
        byte[] streamPayload = new byte[dataLength + 32];

        Assert.True(QuicFrameCodec.TryFormatStreamFrame(
            (byte)(QuicStreamFrameBits.StreamFrameTypeMinimum
                | QuicStreamFrameBits.LengthBitMask
                | (fin ? QuicStreamFrameBits.FinBitMask : 0)),
            streamId,
            offset: 0,
            streamData,
            streamPayload,
            out int streamPayloadLength));

        return streamPayload[..streamPayloadLength];
    }

    private sealed class RecordingTurnPlanner(int selectedWriteIndex, bool shouldScheduleNext = true) : IQuicApplicationSendTurnPlanner
    {
        internal int SelectionCount { get; private set; }

        internal int ContinuationCount { get; private set; }

        public bool ShouldScheduleNext(in QuicApplicationSendTurnContext context)
        {
            ContinuationCount++;
            return shouldScheduleNext;
        }

        public int SelectFirstQueuedWriteIndex(
            ReadOnlySpan<PendingApplicationSendRequest> sortedQueuedWrites,
            QuicQueuedApplicationSendBudget budget)
        {
            SelectionCount++;
            return selectedWriteIndex;
        }
    }

    private sealed class RecordingApplicationSendTurnPolicyProvenanceSink : IQuicApplicationSendTurnPolicyProvenanceSink
    {
        internal List<QuicApplicationSendTurnPolicyProvenance> Provenance { get; } = [];

        public bool TryPublish(in QuicApplicationSendTurnPolicyProvenance provenance)
        {
            Provenance.Add(provenance);
            return true;
        }
    }
}

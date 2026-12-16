// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.Metrics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0629
{
    private const string Flow = "incursa.quic.flow_control.blocked";
    private const string Limit = "incursa.quic.stream_limit.blocked";

    [Fact]
    [Requirement("REQ-QUIC-CRT-0629")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ObserveFlow()
    {
        using var meter = new Probe();
        long client = meter.Get(Flow, "client");
        long server = meter.Get(Flow, "server");
        int callbacks = meter.Callbacks;
        QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Client);
        QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Server);
        QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Server);
        Assert.Equal(callbacks, meter.Callbacks);
        meter.Collect();
        Assert.Equal(client + 1, meter.Get(Flow, "client"));
        Assert.Equal(server + 2, meter.Get(Flow, "server"));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0630")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ObserveLimit()
    {
        using var meter = new Probe();
        int callbacks = meter.Callbacks;
        var expected = new Dictionary<(string Role, string Direction), long>();
        int count = 0;
        foreach (var role in new[] { QuicTlsRole.Client, QuicTlsRole.Server })
        {
            foreach (bool bidi in new[] { false, true })
            {
                string tag = role == QuicTlsRole.Client ? "client" : "server";
                string direction = bidi ? "bidirectional" : "unidirectional";
                expected[(tag, direction)] = meter.Get(Limit, tag, direction) + ++count;
                for (int i = 0; i < count; i++)
                {
                    QuicMetrics.RecordStreamLimitBlocked(role, bidi);
                }
            }
        }

        Assert.Equal(callbacks, meter.Callbacks);
        meter.Collect();
        foreach (var (key, value) in expected)
        {
            Assert.Equal(value, meter.Get(Limit, key.Role, key.Direction));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0631")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ConcurrentTotals()
    {
        using var meter = new Probe();
        var random = new Random(629);
        int[] counts = Enumerable.Range(0, 64).Select(_ => random.Next(1, 128)).ToArray();
        long flow = meter.Get(Flow, "server");
        long limit = meter.Get(Limit, "client", "bidirectional");
        Parallel.ForEach(counts, count =>
        {
            for (int i = 0; i < count; i++)
            {
                QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Server);
                QuicMetrics.RecordStreamLimitBlocked(QuicTlsRole.Client, bidirectional: true);
            }
        });
        meter.Collect();
        Assert.Equal(flow + counts.Sum(), meter.Get(Flow, "server"));
        Assert.Equal(limit + counts.Sum(), meter.Get(Limit, "client", "bidirectional"));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0632")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void RepeatCollection()
    {
        using var meter = new Probe();
        QuicMetrics.RecordStreamLimitBlocked(QuicTlsRole.Server, bidirectional: false);
        meter.Collect();
        long value = meter.Get(Limit, "server", "unidirectional");
        int callbacks = meter.Callbacks;
        meter.Collect();
        Assert.Equal(callbacks + 6, meter.Callbacks);
        Assert.Equal(value, meter.Get(Limit, "server", "unidirectional"));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0633")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Suppression()
    {
        using var meter = new Probe();
        long start = meter.Get(Flow, "client");
        int callbacks = meter.Callbacks;
        using var blocked = new REQ_QUIC_CRT_0595.BlockedWrite(streamLimited: false);
        _ = blocked.Begin(4);
        _ = blocked.Ack();
        Assert.Equal(callbacks, meter.Callbacks);
        meter.Collect();
        Assert.Equal(start + 1, meter.Get(Flow, "client"));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0634")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ListenerLifetime()
    {
        using var first = new Probe();
        using var second = new Probe();
        int callbacks = first.Callbacks;
        first.Dispose();
        long value = second.Get(Flow, "server");
        QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Server);
        second.Collect();
        Assert.Equal(callbacks, first.Callbacks);
        Assert.Equal(value + 1, second.Get(Flow, "server"));
    }

    private sealed class Probe : IDisposable
    {
        private readonly MeterListener listener = new();
        private readonly Dictionary<(string Name, string Role, string? Direction), long> values = [];

        internal Probe()
        {
            listener.InstrumentPublished = static (instrument, owner) =>
            {
                if (instrument.Meter.Name == QuicMetrics.MeterName && instrument.Name is Flow or Limit)
                {
                    owner.EnableMeasurementEvents(instrument);
                }
            };
            listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
            {
                string? role = null;
                string? direction = null;
                foreach (var tag in tags)
                {
                    if (tag.Key == "role")
                    {
                        role = (string?)tag.Value;
                    }
                    else if (tag.Key == "direction")
                    {
                        direction = (string?)tag.Value;
                    }
                }

                Assert.Equal("events", instrument.Unit);
                Assert.Equal(instrument.Name == Flow ? 1 : 2, tags.Length);
                Assert.NotNull(role);
                values[(instrument.Name, role, direction)] = value;
                Callbacks++;
            });
            // The meter name is a constant. Register the instruments before the
            // baseline even when this test is the first user of QUIC metrics.
            System.Runtime.CompilerServices.RuntimeHelpers.RunClassConstructor(typeof(QuicMetrics).TypeHandle);
            listener.Start();
            Collect();
        }

        internal int Callbacks { get; private set; }

        internal long Get(string name, string role, string? direction = null) => values[(name, role, direction)];

        internal void Collect() => listener.RecordObservableInstruments();

        public void Dispose() => listener.Dispose();
    }
}

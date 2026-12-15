// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>
/// Exercises incompatible negotiation, authenticated reselection and bounded pending-key storage.
/// </summary>
[MemoryDiagnoser]
public class QuicVersionRestartBenchmarks
{
    private readonly uint[] preferences = [QuicVersionNegotiation.Version1, QuicVersionNegotiation.Version2];
    private readonly QuicVersionInformation information = new()
    {
        ChosenVersion = QuicVersionNegotiation.Version2,
        AvailableVersions = [0x1a1a1a1a, QuicVersionNegotiation.Version2],
    };
    private readonly byte[] response = new byte[128];
    private readonly byte[] datagram = new byte[1200];
    private int length;
    private QuicConnectionRuntime runtime = null!;
    private QuicConnectionPacketReceivedEvent received = null!;

    /// <summary>Prepares a v2 response and a short header waiting for receive keys.</summary>
    [GlobalSetup]
    public void Setup()
    {
        if (!QuicVersionNegotiation.TryFormatVersionNegotiationResponse(
            preferences[0], [1, 2], [3, 4], information.AvailableVersions, response, out length))
        {
            throw new InvalidOperationException();
        }

        runtime = new QuicConnectionRuntime(CreateState());
        datagram[0] = 0x40;
        received = new QuicConnectionPacketReceivedEvent(1, new QuicConnectionPathIdentity("203.0.113.10"), datagram);
    }

    /// <summary>Parses and selects an offered version.</summary>
    [Benchmark]
    public uint SelectOfferedVersion()
        => QuicPacketParser.TryParseVersionNegotiation(response.AsSpan(0, length), out var packet)
            ? QuicVersionNegotiation.SelectRestartVersion(preferences, packet) ?? 0
            : 0;

    /// <summary>Checks the authenticated version list using the original preference order.</summary>
    [Benchmark]
    public bool ValidateSelection()
        => QuicVersionNegotiation.IsAuthenticatedRestart(preferences, preferences[1], information);

    /// <summary>Exercises admission and eviction at the pending 1-RTT limit.</summary>
    [Benchmark]
    public int DeferApplicationPacket()
    {
        datagram[^1] = unchecked((byte)(datagram[^1] + 1));
        runtime.Transition(received, 1);
        return runtime.DeferredApplicationPacketCount;
    }

    /// <summary>Releases retained packet leases.</summary>
    [GlobalCleanup]
    public void Cleanup() => runtime.Dispose();

    private static QuicConnectionStreamState CreateState()
        => new(
            new QuicConnectionStreamStateOptions(
                IsServer: false,
                InitialConnectionReceiveLimit: 4096,
                InitialConnectionSendLimit: 4096,
                InitialIncomingBidirectionalStreamLimit: 16,
                InitialIncomingUnidirectionalStreamLimit: 16,
                InitialPeerBidirectionalStreamLimit: 16,
                InitialPeerUnidirectionalStreamLimit: 16,
                InitialLocalBidirectionalReceiveLimit: 4096,
                InitialPeerBidirectionalReceiveLimit: 4096,
                InitialPeerUnidirectionalReceiveLimit: 4096,
                InitialLocalBidirectionalSendLimit: 4096,
                InitialLocalUnidirectionalSendLimit: 4096,
                InitialPeerBidirectionalSendLimit: 4096));
}

// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

internal static class QuicS14P2P1TestSupport
{
    internal static readonly QuicConnectionPathIdentity Path = new("203.0.113.11", "198.51.100.20", 443, 12345);

    internal static QuicConnectionRuntime CreateRuntime(IQuicDiagnosticsSink? diagnostics = null)
        => QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithConfirmedHandshakeAndActivePath(Path, diagnostics);

    internal static byte[] BuildQuotedInitialPacket(
        QuicConnectionRuntime runtime,
        byte[]? destinationConnectionId = null,
        byte[]? sourceConnectionId = null)
    {
        byte[] effectiveDestinationConnectionId = destinationConnectionId ?? runtime.CurrentPeerDestinationConnectionId.ToArray();
        byte[] effectiveSourceConnectionId = sourceConnectionId ?? runtime.CurrentHandshakeSourceConnectionId.ToArray();

        return QuicHeaderTestData.BuildLongHeader(
            headerControlBits: 0x40,
            version: QuicVersionNegotiation.Version1,
            destinationConnectionId: effectiveDestinationConnectionId,
            sourceConnectionId: effectiveSourceConnectionId,
            versionSpecificData: QuicHeaderTestData.BuildInitialVersionSpecificData(
                token: [],
                packetNumber: [0x01],
                protectedPayload: [0x02]));
    }
}

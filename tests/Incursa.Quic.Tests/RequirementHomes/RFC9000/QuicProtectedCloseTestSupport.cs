// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

internal static class QuicProtectedCloseTestSupport
{
    internal static void Configure(QuicConnectionRuntime runtime)
    {
        var coordinator = runtime.HandshakeFlowCoordinator;
        if (coordinator.SourceConnectionId.IsEmpty)
        {
            Assert.True(runtime.TrySetHandshakeSourceConnectionId(QuicS17P2P3TestSupport.InitialSourceConnectionId));
        }

        if (coordinator.DestinationConnectionId.IsEmpty)
        {
            Assert.True(runtime.TrySetHandshakeDestinationConnectionId(QuicS17P2P3TestSupport.InitialDestinationConnectionId));
        }

        Assert.True(QuicS12P3TestSupport.TryCreatePacketProtectionMaterial(QuicTlsEncryptionLevel.Handshake, out var keys));
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(0,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)), 0);
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(0,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: keys)), 0);
        Assert.True(runtime.TlsState.TryGetHandshakeProtectPacketProtectionMaterial(out _));
    }

    internal static ReadOnlySpan<byte> OpenFrame(QuicConnectionRuntime runtime, ReadOnlyMemory<byte> datagram)
    {
        Assert.True(runtime.TlsState.TryGetHandshakeProtectPacketProtectionMaterial(out var keys));
        Assert.True(runtime.HandshakeFlowCoordinator.TryOpenHandshakePacket(
            datagram.Span, keys, out var opened, out int offset, out int length));
        var payload = opened.AsSpan(offset, length);
        Assert.True(QuicFrameCodec.TryParseConnectionCloseFrame(payload, out _, out int consumed));
        Assert.False(payload[consumed..].ContainsAnyExcept((byte)0));
        return payload[..consumed];
    }
}

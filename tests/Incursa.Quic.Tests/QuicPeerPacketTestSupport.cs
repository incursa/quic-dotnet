// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

internal static class QuicPeerPacketTestSupport
{
    // A freshly constructed peer must continue after earlier packets such as HANDSHAKE_DONE.
    // For multiple in-flight packets, reuse that peer until they have been delivered.
    internal static void ContinueApplicationSequence(this QuicHandshakeFlowCoordinator peer, QuicConnectionRuntime receiver)
    {
        peer.SetNextApplicationPacketNumberForTests(receiver.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
    }
}

// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-RFC9000-0857")]
public sealed class REQ_QUIC_RFC9000_0857
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0901")]
    [Requirement("REQ-QUIC-CRT-0902")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Ipv6EndpointUsesSupportedNoFragmentControl()
    {
        if (!Socket.OSSupportsIPv6)
        {
            return;
        }

        using QuicConnectionRuntimeEndpoint endpoint = new(1);
        using Socket socket = new(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
        using QuicConnectionEndpointHost host = new(endpoint, socket, new QuicConnectionPathIdentity("::1", "::1", 4443, 4444));
        if (OperatingSystem.IsLinux())
        {
            AssertNoFragment(socket);
        }

        bool enabled = QuicSocketFragmentationControl.TryEnableDontFragmentIfPossible(socket);
        Assert.Equal(OperatingSystem.IsLinux(), enabled);
        Assert.Equal(enabled, QuicSocketFragmentationControl.TryEnableDontFragmentIfPossible(socket));
        if (OperatingSystem.IsLinux())
        {
            AssertNoFragment(socket);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0901")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Ipv6ListenerUsesNoFragmentControlOnLinux()
    {
        if (!OperatingSystem.IsLinux() || !Socket.OSSupportsIPv6)
        {
            return;
        }

        using QuicListenerHost listener = new(
            new IPEndPoint(IPAddress.IPv6Loopback, 0),
            [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions()),
            listenBacklog: 1);
        AssertNoFragment(listener.Socket);
    }

    [Theory]
    [InlineData(AddressFamily.InterNetwork)]
    [InlineData(AddressFamily.InterNetworkV6)]
    [Requirement("REQ-QUIC-CRT-0902")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ClosedSocketsCannotReportSuccessfulSetup(AddressFamily family)
    {
        if (family == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6)
        {
            return;
        }

        using Socket socket = new(family, SocketType.Dgram, ProtocolType.Udp);
        socket.Dispose();
        Assert.False(QuicSocketFragmentationControl.TryEnableDontFragmentIfPossible(socket));
    }

    private static void AssertNoFragment(Socket socket)
    {
        const int ipProtocolIpv6 = 41;
        const int ipv6DontFragment = 62;
        Span<byte> option = stackalloc byte[sizeof(int)];
        Assert.Equal(option.Length, socket.GetRawSocketOption(ipProtocolIpv6, ipv6DontFragment, option));
        Assert.Equal(1, BitConverter.ToInt32(option));
    }
}

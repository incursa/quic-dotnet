// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

internal static class QuicIdentityTestSupport
{
    internal static readonly SslApplicationProtocol Entry = new("entry");
    internal static readonly SslApplicationProtocol Exit = new("exit");
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    internal static X509Certificate2 Identity(bool rsa = false)
    {
        using AsymmetricAlgorithm key = rsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = key is RSA rsaKey
            ? new CertificateRequest("CN=localhost", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=localhost", (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
    }

    internal static ValueTask<QuicListener> Listen(
        IPEndPoint address, X509Certificate2 server, RemoteCertificateValidationCallback? validate)
    {
        var options = CreateSupportedServerOptions(server);
        options.MaxInboundBidirectionalStreams = 4;
        var authentication = options.ServerAuthenticationOptions;
        authentication.ApplicationProtocols = [Exit, Entry];
        authentication.ClientCertificateRequired = validate is not null;
        authentication.RemoteCertificateValidationCallback = validate;
        return QuicListener.ListenAsync(new QuicListenerOptions
        {
            ApplicationProtocols = [Exit, Entry],
            ListenEndPoint = address,
            ListenBacklog = 8,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(options),
        });
    }

    internal static QuicClientConnectionOptions Client(
        IPEndPoint address, X509Certificate2 server, X509Certificate2? client = null, bool exit = false)
    {
        var options = CreateSupportedClientOptions(address, "localhost");
        options.MaxInboundBidirectionalStreams = 4;
        var authentication = options.ClientAuthenticationOptions;
        authentication.ApplicationProtocols = exit ? [Entry, Exit] : [Entry];
        authentication.RemoteCertificateValidationCallback = (_, peer, _, _) =>
            peer is X509Certificate2 presented && presented.RawData.AsSpan().SequenceEqual(server.RawData);
        if (client is not null)
        {
            authentication.ClientCertificates = [client];
        }

        return options;
    }

    internal static async Task WithPair(
        X509Certificate2 server, X509Certificate2? client, RemoteCertificateValidationCallback? validate,
        Func<QuicConnection, QuicConnection, IPEndPoint, Task> verify, bool exit = false)
    {
        using var timeout = new CancellationTokenSource(Timeout);
        var address = GetUnusedLoopbackEndPoint();
        await using var listener = await Listen(address, server, validate);
        await using var dialed = await QuicConnection.ConnectAsync(Client(address, server, client, exit), timeout.Token);
        await using var accepted = await listener.AcceptConnectionAsync(timeout.Token);
        await verify(dialed, accepted, address);
    }

    internal static async Task Exchange(QuicConnection dialed, QuicConnection accepted, IPEndPoint address)
    {
        using var timeout = new CancellationTokenSource(Timeout);
        Assert.Equal(address, dialed.RemoteEndPoint);
        await using var stream = await dialed.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, timeout.Token);
        byte[] request = [1, 2, 3, 4];
        await stream.WriteAsync(request, timeout.Token);
        await using var peer = await accepted.AcceptInboundStreamAsync(timeout.Token);
        var received = new byte[request.Length];
        await peer.ReadExactlyAsync(received, timeout.Token);
        Assert.Equal(request, received);
        Array.Reverse(received);
        await peer.WriteAsync(received, timeout.Token);
        await stream.ReadExactlyAsync(request, timeout.Token);
        Assert.Equal(received, request);
    }
}

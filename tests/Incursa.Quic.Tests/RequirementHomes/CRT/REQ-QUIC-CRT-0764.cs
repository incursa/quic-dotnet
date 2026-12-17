// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicIdentityTestSupport;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0764
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0764")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Present()
    {
        using var server = Identity();
        using var client = Identity();
        int calls = 0;
        await WithPair(server, client, (_, peer, _, _) =>
        {
            Interlocked.Increment(ref calls);
            return peer?.GetCertHashString() == client.Thumbprint;
        }, (dialed, accepted, _) =>
        {
            Assert.True(accepted.Runtime.TlsBridgeDriver.State.PeerCertificateVerifyVerified);
            Assert.Equal(client.Thumbprint, accepted.RemoteCertificate?.Thumbprint);
            Assert.Equal(Exit, accepted.NegotiatedApplicationProtocol);
            Assert.Equal(Exit, dialed.NegotiatedApplicationProtocol);
            return Task.CompletedTask;
        }, exit: true);
        Assert.Equal(1, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0765")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Unrequested()
    {
        using var server = Identity();
        using var client = Identity();
        await WithPair(server, client, null, (_, accepted, _) =>
        {
            Assert.Null(accepted.RemoteCertificate);
            Assert.False(accepted.Runtime.TlsBridgeDriver.State.PeerCertificateVerifyVerified);
            return Task.CompletedTask;
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0766")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Empty()
    {
        using var server = Identity();
        int calls = 0;
        await WithPair(server, null, (_, peer, chain, errors) =>
        {
            Interlocked.Increment(ref calls);
            return peer is null && chain is null && errors == SslPolicyErrors.RemoteCertificateNotAvailable;
        }, (dialed, accepted, endpoint) =>
        {
            Assert.False(accepted.Runtime.TlsBridgeDriver.State.PeerCertificateVerifyVerified);
            Assert.False(accepted.Runtime.TlsBridgeDriver.State.PeerCertificatePolicyAccepted);
            Assert.Null(accepted.RemoteCertificate);
            return Exchange(dialed, accepted, endpoint);
        });
        Assert.Equal(1, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0767")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Decline() => await Reject(present: false, priorApproval: false);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0768")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Deferred()
    {
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        using var held = new ManualResetEventSlim();
        using var server = Identity();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var address = GetUnusedLoopbackEndPoint();
        int calls = 0;
        await using var listener = await Listen(address, server, (_, peer, _, _) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                entered.TrySetResult();
                held.Wait(timeout.Token);
            }

            return peer is null;
        });
        var first = QuicConnection.ConnectAsync(Client(address, server), timeout.Token).AsTask();
        var next = listener.AcceptConnectionAsync(timeout.Token).AsTask();
        try
        {
            await entered.Task.WaitAsync(timeout.Token);
            Assert.False(next.IsCompleted);
            await using var second = await QuicConnection.ConnectAsync(Client(address, server, exit: true), timeout.Token);
            await using var survivor = await next;
            Assert.Equal(Exit, survivor.NegotiatedApplicationProtocol);
        }
        finally
        {
            held.Set();
        }

        await using var original = await first;
        await using var released = await listener.AcceptConnectionAsync(timeout.Token);
        Assert.Equal(Entry, released.NegotiatedApplicationProtocol);
        Assert.Equal(2, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0769")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task RefuseLeaf() => await Reject(present: true, priorApproval: false);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0770")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Traffic()
    {
        using var server = Identity();
        using var client = Identity();
        await WithPair(server, client, (_, peer, _, _) => peer?.GetCertHashString() == client.Thumbprint, Exchange);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0771")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Choice()
    {
        using var server = Identity();
        using var client = Identity();
        var clientOptions = Client(GetUnusedLoopbackEndPoint(), server, client);
        clientOptions.ClientAuthenticationOptions.ClientCertificates!.Add(server);
        Assert.Throws<NotSupportedException>(() => QuicClientConnectionOptionsValidator.Capture(clientOptions, "options"));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0772")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Compatibility()
    {
        using var client = Identity(rsa: true);
        var flight = new QuicClientAuthenticationTestFlight(
            request: QuicTlsCertificateVerifyTestSupport.CreateCertificateRequestTranscript(),
            clientOptions: new SslClientAuthenticationOptions { ClientCertificates = [client] });
        byte[] response = flight.Complete();
        Assert.Equal(new byte[] { 11, 0, 0, 4, 0, 0, 0, 0, 20 }, response[..9]);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0773")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Malformed()
    {
        int calls = 0;
        for (int i = 4; i < 8; i++)
        {
            for (int bit = 1; bit < 256; bit <<= 1)
            {
                var (driver, _, _) = REQ_QUIC_CRT_0124.PrepareClientCertificate((_, _, _, _) =>
                {
                    calls++;
                    return true;
                }, false, sendCertificate: false);
                byte[] input = [11, 0, 0, 4, 0, 0, 0, 0];
                input[i] = (byte)bit;
                var updates = driver.ProcessCryptoFrame(QuicTlsEncryptionLevel.Handshake, input);
                Assert.Contains(updates, update => update.Kind == QuicTlsUpdateKind.FatalAlert);
                Assert.False(driver.State.PeerFinishedVerified);
            }
        }

        Assert.Equal(0, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0774")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Isolation() => await Reject(present: false, priorApproval: true);

    private static async Task Reject(bool present, bool priorApproval)
    {
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        using var server = Identity();
        using var client = present ? Identity() : null;
        int count = 0;
        var address = GetUnusedLoopbackEndPoint();
        await using var listener = await Listen(address, server, (_, peer, _, _) =>
        {
            Assert.Equal(present, peer is not null);
            return Interlocked.Increment(ref count) == 1 && priorApproval;
        });
        if (priorApproval)
        {
            await using var first = await QuicConnection.ConnectAsync(Client(address, server), timeout.Token);
            await using var prior = await listener.AcceptConnectionAsync(timeout.Token);
            Assert.Null(prior.RemoteCertificate);
        }

        var acceptance = listener.AcceptConnectionAsync(timeout.Token).AsTask();
        var dial = QuicConnection.ConnectAsync(Client(address, server, client), timeout.Token).AsTask();
        try
        {
            var error = await Assert.ThrowsAsync<QuicException>(() => acceptance);
            Assert.NotEqual(QuicError.CallbackError, error.QuicError);
            Assert.Equal(priorApproval ? 2 : 1, count);
        }
        finally
        {
            try
            {
                await using var connection = await dial;
            }
            catch (QuicException)
            {
                // The peer may observe the server's rejection before returning from ConnectAsync.
            }
        }
    }
}

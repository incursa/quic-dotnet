// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicPostHandshakeTicketTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0687
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0687")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Error()
    {
        var driver = CreateFinishedClientDriver();
        var update = Assert.Single(Send(driver, Request()));
        Assert.Equal(QuicTlsUpdateKind.ProhibitedCertificateRequest, update.Kind);
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(10, update), 10);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        Assert.Equal(QuicTransportErrorCode.ProtocolViolation, runtime.TerminalState?.Close.TransportErrorCode);
        Assert.Equal(QuicTransportErrorCode.ProtocolViolation, driver.State.FatalAlertCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0688")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Split()
    {
        var request = Request();
        for (int i = 1; i < request.Length; i++)
        {
            var driver = CreateFinishedClientDriver();
            Assert.Empty(Send(driver, request[..i]));
            Assert.False(driver.State.IsTerminal);
            Assert.Equal(QuicTlsUpdateKind.ProhibitedCertificateRequest, Assert.Single(Send(driver, request[i..])).Kind);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0689")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoResponse()
    {
        var driver = CreateFinishedClientDriver();
        var updates = Send(driver, Request());
        Assert.True(driver.State.IsTerminal);
        Assert.DoesNotContain(updates, x => x.Kind == QuicTlsUpdateKind.CryptoDataAvailable);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0690")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Repeat()
    {
        var driver = CreateFinishedClientDriver();
        Send(driver, Request());
        Assert.Empty(Send(driver, Request()));
        Assert.Equal(QuicTransportErrorCode.ProtocolViolation, driver.State.FatalAlertCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0691")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void KeyUpdate()
    {
        var driver = CreateFinishedClientDriver();
        Assert.Single(Send(driver, CreateProhibitedKeyUpdatePostHandshakeMessage()));
        Assert.Equal(QuicTransportErrorCode.KeyUpdateError, driver.State.FatalAlertCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0692")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Unknown()
    {
        var driver = CreateFinishedClientDriver();
        Assert.Single(Send(driver, [0xFE, 0, 0, 1, 0, .. Request()]));
        Assert.Equal(QuicTransportErrorCode.ProtocolViolation, driver.State.FatalAlertCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0693")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Bounds()
    {
        var random = new Random(693);
        foreach (var size in new[] { 0, 1, 2, 7, 33, 255, 256, 1024 })
        {
            var driver = CreateFinishedClientDriver();
            var bytes = new byte[size];
            random.NextBytes(bytes);
            var message = QuicTlsServerFlightTestSupport.WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateRequest, bytes);
            Assert.Single(Send(driver, message));
            Assert.Equal(QuicTransportErrorCode.ProtocolViolation, driver.State.FatalAlertCode);
        }
    }

    private static byte[] Request() => QuicTlsCertificateVerifyTestSupport.CreateCertificateRequestTranscript();

    private static QuicTlsStateUpdateBatch Send(QuicTlsTransportBridgeDriver driver, byte[] message)
        => driver.ProcessCryptoFrame(QuicTlsEncryptionLevel.OneRtt, message);
}

// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0529
{
    private static readonly QuicConnectionPathIdentity Start = new("192.0.2.10", RemotePort: 443);
    private static readonly QuicConnectionPathIdentity Next = new("192.0.2.20", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0529")]
    [Requirement("REQ-QUIC-CRT-0081")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Transform()
    {
        byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        byte[] token = Token(44);
        using var hmac = new HMACSHA256(key);
        byte[] expected = hmac.ComputeHash(token);
        Assert.True(QuicConnectionStatelessResetTokenKey.TryCreate(key, token, out var index));
        Assert.Equal(BinaryPrimitives.ReadUInt64LittleEndian(expected), index.Part0);
        Assert.Equal(BinaryPrimitives.ReadUInt64LittleEndian(expected.AsSpan(8)), index.Part1);
        Assert.Equal(BinaryPrimitives.ReadUInt64LittleEndian(expected.AsSpan(16)), index.Part2);
        Assert.Equal(BinaryPrimitives.ReadUInt64LittleEndian(expected.AsSpan(24)), index.Part3);
        Assert.False(QuicConnectionStatelessResetTokenKey.TryCreate(key, token.AsSpan(1), out _));
        Assert.False(QuicConnectionStatelessResetTokenKey.TryCreate([], token, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0530")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Separate()
    {
        using var first = new QuicConnectionRuntimeEndpoint(1);
        using var second = new QuicConnectionRuntimeEndpoint(1);
        using var a = Runtime();
        using var b = Runtime();
        var h1 = Register(first, a, Token(2));
        var h2 = Register(second, b, Token(2));
        var left = Assert.Single(first.StatelessResetBindingsByMatchKey).Key;
        var right = Assert.Single(second.StatelessResetBindingsByMatchKey).Key;
        Assert.NotEqual(left.TokenKey, right.TokenKey);
        Assert.Equal(h1, Lookup(first, Start, Token(2)));
        Assert.Equal(h2, Lookup(second, Start, Token(2)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0531")]
    [Requirement("RFC9000-S10-3-1-P4-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Confirm()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var runtime = Runtime();
        Register(endpoint, runtime, Token(5));
        var entry = Assert.Single(endpoint.StatelessResetBindingsByMatchKey);
        endpoint.StatelessResetBindingsByMatchKey[entry.Key] = entry.Value with { Token = Token(6) };
        Assert.Null(Lookup(endpoint, Start, Token(5)));
        Assert.Null(Lookup(endpoint, Start, Token(6)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0532")]
    [Requirement("RFC9000-S10-3-1-P1-S4-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void AllPositions()
    {
        byte[] candidates = [.. Token(1), .. Token(2), .. Token(3), .. Token(4)];
        for (byte i = 1; i <= 4; i++)
        {
            Assert.True(QuicStatelessReset.MatchesAnyStatelessResetToken(Datagram(Token(i)), candidates));
        }

        Assert.False(QuicStatelessReset.MatchesAnyStatelessResetToken(Datagram(Token(5)), candidates));
        Assert.True(QuicStatelessReset.MatchesAnyStatelessResetToken(Datagram(Token(1)), [.. candidates, .. candidates]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0533")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Invalid()
    {
        byte[] datagram = Datagram(Token(1));
        Assert.False(QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, []));
        Assert.False(QuicStatelessReset.MatchesAnyStatelessResetToken(datagram.AsSpan(0, 15), Token(1)));
        for (int length = 1; length < 16; length++)
        {
            Assert.False(QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, [.. Token(1), .. new byte[length]]));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0534")]
    [Requirement("REQ-QUIC-CRT-0082")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Move()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var runtime = Runtime();
        var handle = Register(endpoint, runtime, Token(6));
        var before = Assert.Single(endpoint.StatelessResetBindingsByMatchKey).Key;
        Assert.True(endpoint.TryApplyEffect(handle, new QuicConnectionPromoteActivePathEffect(Next)));
        var after = Assert.Single(endpoint.StatelessResetBindingsByMatchKey).Key;
        Assert.Equal(before.TokenKey, after.TokenKey);
        Assert.NotEqual(before.RemoteAddress, after.RemoteAddress);
        Assert.Null(Lookup(endpoint, Start, Token(6)));
        Assert.Equal(handle, Lookup(endpoint, Next, Token(6)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0535")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Retire()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Token(7));
        var b = Register(endpoint, second, Token(8));
        Assert.True(endpoint.TryRetireStatelessResetToken(a, 1));
        Assert.Single(endpoint.StatelessResetBindingsByMatchKey);
        Assert.Null(Lookup(endpoint, Start, Token(7)));
        Assert.Equal(b, Lookup(endpoint, Start, Token(8)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0536")]
    [Requirement("REQ-QUIC-CRT-0015")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Ownership()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var runtime = Runtime();
        byte[] original = Token(10);
        var handle = Register(endpoint, runtime, original);
        Array.Clear(original);
        Assert.Null(Lookup(endpoint, Start, original));
        Assert.Equal(handle, Lookup(endpoint, Start, Token(10)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0537")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Release()
    {
        await using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var runtime = Runtime();
        Register(endpoint, runtime, Token(11));
        Assert.Single(endpoint.StatelessResetBindingsByMatchKey);
        await endpoint.DisposeAsync();
        Assert.Empty(endpoint.StatelessResetBindingsByMatchKey);
        Assert.Empty(endpoint.StatelessResetBindingsByConnectionId);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0538")]
    [Requirement("RFC9000-S10-3-1-P1-S1-R01")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Variants()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var runtime = Runtime();
        byte[] token = Token(9);
        var handle = Register(endpoint, runtime, token);
        for (int bit = 0; bit < 128; bit++)
        {
            byte[] changed = token.ToArray();
            changed[bit / 8] ^= (byte)(1 << (bit % 8));
            Assert.False(QuicStatelessReset.MatchesAnyStatelessResetToken(Datagram(changed), token));
            Assert.Null(Lookup(endpoint, Start, changed));
        }

        Assert.Equal(handle, Lookup(endpoint, Start, token));
    }

    private static QuicConnectionRuntime Runtime() => new(QuicConnectionStreamStateTestHelpers.CreateState());

    private static QuicConnectionHandle Register(QuicConnectionRuntimeEndpoint endpoint, QuicConnectionRuntime runtime, byte[] token)
    {
        var handle = endpoint.AllocateConnectionHandle();
        Assert.True(endpoint.TryRegisterConnection(handle, runtime));
        Assert.True(endpoint.TryApplyEffect(handle, new QuicConnectionUpdateEndpointBindingsEffect(Start)));
        Assert.True(endpoint.TryRegisterStatelessResetToken(handle, 1, token));
        return handle;
    }

    private static byte[] Token(byte seed) => QuicStatelessResetRequirementTestData.CreateToken(seed);

    private static byte[] Datagram(byte[] token)
    {
        byte[] datagram = QuicStatelessResetRequirementTestData.FormatDatagram(token);
        datagram[0] = 0x40;
        return datagram;
    }

    private static QuicConnectionHandle? Lookup(QuicConnectionRuntimeEndpoint endpoint, QuicConnectionPathIdentity path, byte[] token)
        => endpoint.ReceiveDatagram(Datagram(token), path).Handle;
}

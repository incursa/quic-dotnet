// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures updates to endpoint bindings shared by connection owners.</summary>
[MemoryDiagnoser]
public class QuicEndpointBindingBenchmarks
{
    private readonly QuicConnectionPathIdentity original = new("192.0.2.1", RemotePort: 443);
    private readonly QuicConnectionPathIdentity next = new("192.0.2.2", RemotePort: 443);
    private readonly byte[] token = new byte[16];
    private QuicConnectionRuntimeEndpoint endpoint = null!;
    private QuicConnectionRuntime runtime = null!;
    private QuicConnectionHandle handle;

    /// <summary>Prepare two live sequences that move together.</summary>
    [GlobalSetup]
    public void Setup()
    {
        endpoint = new QuicConnectionRuntimeEndpoint(1);
        runtime = new QuicConnectionRuntime(new QuicConnectionStreamState(
            new QuicConnectionStreamStateOptions(false, 64, 64, 4, 4, 4, 4, 8, 8, 8, 8, 8, 8)));
        handle = endpoint.AllocateConnectionHandle();
        if (!endpoint.TryRegisterConnection(handle, runtime)
            || !endpoint.TryUpdateEndpointBinding(handle, original)
            || !endpoint.TryRegisterStatelessResetToken(handle, 1, [1, .. new byte[15]])
            || !endpoint.TryRegisterStatelessResetToken(handle, 2, [2, .. new byte[15]]))
        {
            throw new InvalidOperationException("Endpoint registration failed.");
        }
    }

    /// <summary>Release connection and endpoint resources.</summary>
    [GlobalCleanup]
    public void Cleanup()
    {
        endpoint.Dispose();
        runtime.Dispose();
    }

    /// <summary>Register and retire one more sequence on a live connection.</summary>
    [Benchmark]
    public bool RegisterAndRetire() =>
        endpoint.TryRegisterStatelessResetToken(handle, 3, token)
        && endpoint.TryRetireStatelessResetToken(handle, 3);

    /// <summary>Move a set of bindings to another address and back.</summary>
    [Benchmark(OperationsPerInvoke = 2)]
    public bool MoveBindings() =>
        endpoint.TryUpdateEndpointBinding(handle, next)
        && endpoint.TryUpdateEndpointBinding(handle, original);
}

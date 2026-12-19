// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Sockets;

namespace Incursa.Quic;

/// <summary>
/// Requests a bounded kernel queue for a socket serving multiple inbound sources.
/// </summary>
internal static class QuicSocketReceiveBuffer
{
    internal const int TargetBytes = 4 * 1024 * 1024;

    internal static void TryIncrease(Socket socket, int concurrency)
        => TryIncrease(socket, concurrency,
            static target => target.ReceiveBufferSize,
            static (target, size) => target.ReceiveBufferSize = size);

    internal static void TryIncrease(
        Socket socket,
        int concurrency,
        Func<Socket, int> readSize,
        Action<Socket, int> requestSize)
    {
        if (concurrency <= 1)
        {
            return;
        }

        try
        {
            if (readSize(socket) < TargetBytes)
            {
                requestSize(socket, TargetBytes);
            }
        }
        catch (Exception error) when (error is SocketException or NotSupportedException)
        {
            // The operating system can cap or reject an optional receive queue request.
        }
    }
}

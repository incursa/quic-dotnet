// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Sockets;

namespace Incursa.Quic;

/// <summary>
/// Applies best-effort IP fragmentation controls to runtime-owned UDP sockets.
/// </summary>
internal static class QuicSocketFragmentationControl
{
    internal static bool TryEnableDontFragmentIfPossible(Socket socket)
    {
        ArgumentNullException.ThrowIfNull(socket);

        try
        {
            if (socket.AddressFamily == AddressFamily.InterNetworkV6 && OperatingSystem.IsLinux())
            {
                const int ipProtocolIpv6 = 41;
                const int ipv6DontFragment = 62;
                Span<byte> option = stackalloc byte[sizeof(int)];
                _ = BitConverter.TryWriteBytes(option, 1);
                socket.SetRawSocketOption(ipProtocolIpv6, ipv6DontFragment, option);
                option.Clear();
                return socket.GetRawSocketOption(ipProtocolIpv6, ipv6DontFragment, option) == option.Length
                    && BitConverter.ToInt32(option) != 0;
            }

            if (socket.AddressFamily != AddressFamily.InterNetwork)
            {
                return false;
            }

            socket.DontFragment = true;
            return socket.DontFragment;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }
}

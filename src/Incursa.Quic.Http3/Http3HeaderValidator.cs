// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Globalization;
using Incursa.Qpack;

namespace Incursa.Quic.Http3;

/// <summary>
/// Validates HTTP/3 header and trailer field sections according to RFC 9114.
/// </summary>
public static class Http3HeaderValidator
{
    private const int MinimumStatusCode = 100;
    private const int MaximumStatusCode = 999;
    private static readonly string[] RequestPseudoHeaders = [":method", ":scheme", ":authority", ":path", ":protocol"];
    private static readonly string[] ResponsePseudoHeaders = [":status"];
    private static readonly string[] ProhibitedFields =
    [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ];

    /// <summary>
    /// Validates a request header section.
    /// </summary>
    public static Http3HeaderValidationResult ValidateRequestHeaders(
        IReadOnlyList<QPackFieldLine> headers,
        ulong receivedDataLength = 0,
        bool validateContentLength = true)
    {
        RequestFields fields = ValidateRequestFields(headers, receivedDataLength, validateContentLength);
        return new Http3HeaderValidationResult(fields.Method, fields.Scheme, fields.Authority, fields.Path, null, fields.Protocol);
    }

    internal static RequestFields ValidateRequestFields(
        IReadOnlyList<QPackFieldLine> headers,
        ulong receivedDataLength = 0,
        bool validateContentLength = true)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ValidateCommonFields(headers, Http3MessageType.Request, trailers: false);

        string? method = null;
        string? scheme = null;
        string? authority = null;
        string? path = null;
        string? protocol = null;
        string? host = null;
        bool hasContentLength = false;
        ulong expectedContentLength = 0;

        for (int index = 0; index < headers.Count; index++)
        {
            QPackFieldLine header = headers[index];
            switch (header.Name)
            {
                case ":method":
                    method = SetOnce(method, header.Name, header.Value);
                    break;
                case ":scheme":
                    scheme = SetOnce(scheme, header.Name, header.Value);
                    break;
                case ":authority":
                    authority = SetOnce(authority, header.Name, header.Value);
                    break;
                case ":path":
                    path = SetOnce(path, header.Name, header.Value);
                    break;
                case ":protocol":
                    protocol = SetOnce(protocol, header.Name, header.Value);
                    break;
                case "host":
                    host = SetOnce(host, header.Name, header.Value);
                    break;
                case "content-length":
                    ulong contentLength = ParseContentLength(header.Value);
                    if (validateContentLength)
                    {
                        AccumulateContentLength(ref hasContentLength, ref expectedContentLength, contentLength);
                    }

                    break;
                case "te" when header.Value != "trailers":
                    throw MessageError("HTTP/3 request TE field values are limited to 'trailers'.");
            }
        }

        if (string.IsNullOrEmpty(method))
        {
            throw MessageError("HTTP/3 requests require exactly one :method pseudo-header.");
        }

        bool isConnect = method == "CONNECT";
        bool isExtendedConnect = isConnect && protocol is not null;
        if (protocol is not null && !isConnect)
        {
            throw MessageError("HTTP/3 :protocol is only valid on Extended CONNECT requests.");
        }

        if (!isConnect && string.IsNullOrEmpty(scheme))
        {
            throw MessageError("HTTP/3 requests require exactly one :scheme pseudo-header.");
        }

        if (!isConnect && string.IsNullOrEmpty(path))
        {
            throw MessageError("HTTP/3 requests require exactly one :path pseudo-header.");
        }

        if (isConnect)
        {
            if (isExtendedConnect)
            {
                if (string.IsNullOrEmpty(protocol) || string.IsNullOrEmpty(scheme) || string.IsNullOrEmpty(path) || string.IsNullOrEmpty(authority))
                {
                    throw MessageError("HTTP/3 Extended CONNECT requests require :protocol, :scheme, :authority, and :path.");
                }
            }
            else if (scheme is not null || path is not null || string.IsNullOrEmpty(authority))
            {
                throw MessageError("HTTP/3 CONNECT requests require :authority and must omit :scheme and :path.");
            }
        }
        else if (scheme is "http" or "https")
        {
            if (string.IsNullOrEmpty(authority) && string.IsNullOrEmpty(host))
            {
                throw MessageError("HTTP/3 http and https requests require :authority or Host.");
            }

            if (authority is not null && authority.Length == 0)
            {
                throw MessageError("HTTP/3 :authority must not be empty when present.");
            }

            if (host is not null && host.Length == 0)
            {
                throw MessageError("HTTP/3 Host must not be empty when present.");
            }

            if (authority is not null && host is not null && authority != host)
            {
                throw MessageError("HTTP/3 :authority and Host values must match when both are present.");
            }

            if (path is not null && path.Length == 0)
            {
                throw MessageError("HTTP/3 http and https requests require a non-empty :path.");
            }
        }

        if (validateContentLength)
        {
            ValidateContentLength(hasContentLength, expectedContentLength, receivedDataLength);
        }

        return new RequestFields(method, scheme, authority ?? host, path, protocol);
    }

    /// <summary>
    /// Validates a response header section.
    /// </summary>
    public static Http3HeaderValidationResult ValidateResponseHeaders(
        IReadOnlyList<QPackFieldLine> headers,
        ulong receivedDataLength = 0,
        bool validateContentLength = true)
    {
        int statusCode = ValidateResponseFields(headers, receivedDataLength, validateContentLength);
        return new Http3HeaderValidationResult(null, null, null, null, statusCode);
    }

    internal static int ValidateResponseFields(
        IReadOnlyList<QPackFieldLine> headers,
        ulong receivedDataLength = 0,
        bool validateContentLength = true)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ValidateCommonFields(headers, Http3MessageType.Response, trailers: false);

        int? statusCode = null;
        bool hasContentLength = false;
        ulong expectedContentLength = 0;
        for (int index = 0; index < headers.Count; index++)
        {
            QPackFieldLine header = headers[index];
            switch (header.Name)
            {
                case ":status":
                    if (statusCode.HasValue)
                    {
                        throw MessageError("HTTP/3 responses require exactly one :status pseudo-header.");
                    }

                    statusCode = ParseStatus(header.Value);
                    break;
                case "content-length":
                    ulong contentLength = ParseContentLength(header.Value);
                    if (validateContentLength)
                    {
                        AccumulateContentLength(ref hasContentLength, ref expectedContentLength, contentLength);
                    }

                    break;
                case "te":
                    throw MessageError("HTTP/3 responses must not contain TE.");
            }
        }

        if (!statusCode.HasValue)
        {
            throw MessageError("HTTP/3 responses require exactly one :status pseudo-header.");
        }

        if (validateContentLength)
        {
            ValidateContentLength(hasContentLength, expectedContentLength, receivedDataLength);
        }

        return statusCode.Value;
    }

    /// <summary>
    /// Validates an HTTP/3 trailer section.
    /// </summary>
    public static void ValidateTrailers(IReadOnlyList<QPackFieldLine> trailers, Http3MessageType messageType)
    {
        ArgumentNullException.ThrowIfNull(trailers);
        ValidateCommonFields(trailers, messageType, trailers: true);
    }

    private static void ValidateCommonFields(
        IReadOnlyList<QPackFieldLine> fields,
        Http3MessageType messageType,
        bool trailers)
    {
        bool regularFieldSeen = false;
        for (int index = 0; index < fields.Count; index++)
        {
            QPackFieldLine field = fields[index];
            if (string.IsNullOrEmpty(field.Name))
            {
                throw MessageError("HTTP/3 field names must not be empty.");
            }

            if (ContainsUppercaseAscii(field.Name))
            {
                throw MessageError("HTTP/3 field names must be lowercase.");
            }

            bool pseudoHeader = field.Name[0] == ':';
            if (pseudoHeader)
            {
                if (trailers)
                {
                    throw MessageError("HTTP/3 trailers must not contain pseudo-headers.");
                }

                if (regularFieldSeen)
                {
                    throw MessageError("HTTP/3 pseudo-headers must precede regular fields.");
                }

                ValidatePseudoHeaderName(field.Name, messageType);
                continue;
            }

            regularFieldSeen = true;
            ValidateRegularFieldName(field.Name);
        }
    }

    private static void ValidatePseudoHeaderName(string name, Http3MessageType messageType)
    {
        string[] allowed = messageType == Http3MessageType.Request ? RequestPseudoHeaders : ResponsePseudoHeaders;
        foreach (string candidate in allowed)
        {
            if (name == candidate)
            {
                return;
            }
        }

        throw MessageError("HTTP/3 field section contains an undefined or invalid pseudo-header.");
    }

    private static void ValidateRegularFieldName(string name)
    {
        foreach (char character in name)
        {
            if (!IsTokenCharacter(character))
            {
                throw MessageError("HTTP/3 field name contains an invalid character.");
            }
        }

        foreach (string prohibited in ProhibitedFields)
        {
            if (name == prohibited)
            {
                throw MessageError("HTTP/3 field section contains a prohibited connection-specific field.");
            }
        }
    }

    private static bool ContainsUppercaseAscii(string value)
    {
        foreach (char character in value)
        {
            if (character is >= 'A' and <= 'Z')
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTokenCharacter(char character)
    {
        return character is >= 'a' and <= 'z'
            || character is >= '0' and <= '9'
            || character is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';
    }

    private static string SetOnce(string? current, string name, string value)
    {
        if (current is not null)
        {
            throw MessageError($"HTTP/3 field section contains duplicate {name} pseudo-header.");
        }

        return value;
    }

    private static int ParseStatus(string value)
    {
        if (value.Length != 3 || !int.TryParse(value, out int statusCode) || statusCode < MinimumStatusCode || statusCode > MaximumStatusCode)
        {
            throw MessageError("HTTP/3 :status must be a three-digit status code.");
        }

        return statusCode;
    }

    private static ulong ParseContentLength(string value)
    {
        if (value.Length == 0 || !ulong.TryParse(value, out ulong length))
        {
            throw MessageError("HTTP/3 Content-Length is invalid.");
        }

        return length;
    }

    private static void AccumulateContentLength(ref bool hasContentLength, ref ulong expectedContentLength, ulong contentLength)
    {
        if (!hasContentLength)
        {
            hasContentLength = true;
            expectedContentLength = contentLength;
            return;
        }

        if (contentLength != expectedContentLength)
        {
            throw MessageError("HTTP/3 duplicate Content-Length values must match.");
        }
    }

    private static void ValidateContentLength(bool hasContentLength, ulong expectedContentLength, ulong receivedDataLength)
    {
        if (!hasContentLength || expectedContentLength == receivedDataLength)
        {
            return;
        }

        throw MessageError(
            string.Create(
                CultureInfo.InvariantCulture,
                $"HTTP/3 Content-Length does not match received DATA length. Expected {expectedContentLength}, received {receivedDataLength}."));
    }

    private static Http3Exception MessageError(string message)
    {
        return new Http3Exception(Http3ErrorCode.MessageError, message);
    }

    internal readonly record struct RequestFields(string? Method, string? Scheme, string? Authority, string? Path, string? Protocol)
    {
        internal bool IsExtendedConnect => Method == "CONNECT" && Protocol is not null;
    }
}

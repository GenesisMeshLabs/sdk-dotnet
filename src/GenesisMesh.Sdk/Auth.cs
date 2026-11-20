using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using NSec.Cryptography;

namespace GenesisMesh;

/// <summary>
/// Admin authentication helpers for the Genesis Mesh Network Authority.
/// </summary>
public static class Auth
{
    /// <summary>
    /// How this SDK writes request bodies and reads the NA's responses. Keys are matched in their own
    /// case only (v1.3.1): before, <c>{"authorized":false,"Authorized":true}</c> read as authorized,
    /// where every other implementation reads <c>Authorized</c> as a key it does not know.
    /// <para>
    /// Read-only (1.8.0): setting a property throws <see cref="InvalidOperationException"/>. Before, any code in
    /// the process could turn case-insensitive matching back on and undo the 1.3.1 defence for every client.
    /// To serialize with other settings, copy it: <c>new JsonSerializerOptions(Auth.SerializerOptions)</c>.
    /// </para>
    /// </summary>
    public static readonly JsonSerializerOptions SerializerOptions = ReadOnlyOptions();

    private static JsonSerializerOptions ReadOnlyOptions()
    {
        var options = new JsonSerializerOptions
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        };
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }

    /// <summary>
    /// Canonical JSON of a .NET value, byte-identical to Python's
    /// json.dumps(value, sort_keys=True, separators=(",",":")) of what the NA parses
    /// (see <see cref="Canonical"/>). Used for admin request signatures.
    /// </summary>
    public static byte[] CanonicalJson(object? value)
    {
        var json = JsonSerializer.Serialize(value, SerializerOptions);
        using var doc = JsonDocument.Parse(json);
        return Encoding.UTF8.GetBytes(Canonical.Of(doc.RootElement));
    }

    /// <summary>
    /// Decodes a base64-encoded 32-byte Ed25519 seed (standard or no-padding encoding).
    /// </summary>
    public static byte[] LoadSeed(string seedBase64)
    {
        if (!TryDecodeBase64(seedBase64.Trim(), out var seed) || seed is null)
            throw new ArgumentException("Invalid signing key base64.", nameof(seedBase64));
        if (seed.Length != 32)
            throw new ArgumentException($"Signing key must be 32 bytes, got {seed.Length}.", nameof(seedBase64));
        return seed;
    }

    private static bool TryDecodeBase64(string s, out byte[]? result)
    {
        try { result = Convert.FromBase64String(s); return true; }
        catch
        {
            // Try raw (unpadded) base64
            var padded = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
            try { result = Convert.FromBase64String(padded); return true; }
            catch { result = null; return false; }
        }
    }

    /// <summary>The admin signature format this SDK produces (Genesis Mesh 1.0.2).</summary>
    public const int AdminSignatureVersion = 2;

    /// <summary>
    /// The canonical bytes an operator signs for <paramref name="request"/>
    /// (signature version 2): {v, method, path, query, audience, body, key_id, timestamp, nonce}.
    /// </summary>
    public static byte[] AdminSigningPayload(AdminRequest request, string keyId, string timestamp, string nonce)
    {
        // A decoded path may itself contain '?' (from %3F); query parameters go in Query.
        if (!request.Path.StartsWith('/'))
            throw new ArgumentException("Admin request path must start with '/'.", nameof(request));

        var query = new Dictionary<string, object?>();
        if (request.Query is not null)
            foreach (var (name, values) in request.Query)
                query[name] = values.ToList();

        var payload = new Dictionary<string, object?>
        {
            ["v"] = AdminSignatureVersion,
            ["method"] = request.Method.ToUpperInvariant(),
            ["path"] = request.Path,
            ["query"] = query,
            ["audience"] = request.Audience,
            ["body"] = request.Body ?? new Dictionary<string, object?>(),
            ["key_id"] = keyId,
            ["timestamp"] = timestamp,
            ["nonce"] = nonce,
        };
        return CanonicalJson(payload);
    }

    /// <summary>
    /// Computes the four X-Admin-* request headers for one admin request.
    /// <para>
    /// The signature (version 2) binds the HTTP method, the request path, the
    /// query parameters, the target NA's public key and the body.
    /// <paramref name="timestamp"/> and <paramref name="nonce"/> may be fixed
    /// to reproduce a signature (tests and conformance vectors).
    /// </para>
    /// </summary>
    public static AdminHeaders BuildAdminHeaders(
        AdminRequest request, string keyId, byte[] seed, string? timestamp = null, string? nonce = null)
    {
        timestamp ??= DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture) + "Z";
        nonce ??= Guid.NewGuid().ToString();

        var canonical = AdminSigningPayload(request, keyId, timestamp, nonce);
        var sig = SignatureAlgorithm.Ed25519.Sign(
            Key.Import(SignatureAlgorithm.Ed25519, seed, KeyBlobFormat.RawPrivateKey),
            canonical);

        return new AdminHeaders
        {
            KeyId = keyId,
            Signature = Convert.ToBase64String(sig),
            Timestamp = timestamp,
            Nonce = nonce,
        };
    }

    /// <summary>
    /// The four X-Admin-* request headers for one admin request, signed by <paramref name="signer"/> under its key ID
    /// (<see cref="BuildAdminHeaders"/> with a seed).
    /// </summary>
    /// <param name="request">What the signature binds.</param>
    /// <param name="signer">The operator key.</param>
    /// <param name="timestamp">A fixed timestamp, to reproduce a signature; the current time when null.</param>
    /// <param name="nonce">A fixed nonce, to reproduce a signature; a new one when null.</param>
    /// <param name="cancellationToken">Passed to the signer.</param>
    /// <exception cref="InvalidOperationException">The signer returned a signature that is not 64 bytes.</exception>
    public static async Task<AdminHeaders> BuildAdminHeadersAsync(
        AdminRequest request, ISigner signer, string? timestamp = null, string? nonce = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        timestamp ??= DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture) + "Z";
        nonce ??= Guid.NewGuid().ToString();

        // Read once: the header must name the key ID that was signed.
        var keyId = signer.KeyId;
        var canonical = AdminSigningPayload(request, keyId, timestamp, nonce);
        var sig = await signer.SignAsync(canonical, cancellationToken).ConfigureAwait(false);
        if (sig is not { Length: 64 })
            throw new InvalidOperationException("genesismesh: the signer returned a signature that is not 64 bytes");

        return new AdminHeaders
        {
            KeyId = keyId,
            Signature = Convert.ToBase64String(sig),
            Timestamp = timestamp,
            Nonce = nonce,
        };
    }
}

/// <summary>
/// What an admin signature binds (signature version 2, Genesis Mesh 1.0.2): the
/// HTTP method, the path the NA serves (decoded, without the query string),
/// the target NA's public key (network_authority.public_key in its /sovereign.json), the
/// JSON body (null signs {}) and the query parameters as sent.
/// </summary>
public sealed record AdminRequest(
    string Method,
    string Path,
    string Audience,
    object? Body = null,
    IReadOnlyDictionary<string, IReadOnlyList<string>>? Query = null);

/// <summary>The four X-Admin-* headers used to authenticate admin API requests.</summary>
public sealed class AdminHeaders
{
    /// <summary><c>X-Admin-Key-Id</c>: the operator key the NA checks the signature with.</summary>
    public string KeyId { get; init; } = "";

    /// <summary><c>X-Admin-Signature</c>: base64 Ed25519 signature over the signed payload.</summary>
    public string Signature { get; init; } = "";

    /// <summary><c>X-Admin-Timestamp</c>: when the request was signed; the NA refuses one outside its clock window.</summary>
    public string Timestamp { get; init; } = "";

    /// <summary><c>X-Admin-Nonce</c>: a value used once, so the NA refuses a replayed request.</summary>
    public string Nonce { get; init; } = "";
}

/// <summary>
/// Strings written whole: System.Text.Json writes an unpaired surrogate as U+FFFD, so a record would sign, and a
/// request would carry, another value than the caller's. It is refused instead (<c>lone_surrogate</c>), as the
/// TypeScript SDK refuses it.
/// </summary>
internal sealed class WholeStrings : JsonConverter<string>
{
    /// <summary><see cref="Auth.SerializerOptions"/>, writing strings whole: what signed records and request bodies are written with.</summary>
    internal static readonly JsonSerializerOptions Options = new(Auth.SerializerOptions)
    {
        Converters = { new WholeStrings(), new WholeChars(), new WholeNodes() },
    };

    // Only written with: answers and records are read with Auth.SerializerOptions.
    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.GetString();

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Whole(value));

    public override void WriteAsPropertyName(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WritePropertyName(Whole(value));

    /// <summary><paramref name="value"/>, or a <see cref="StrictJsonException"/> when it holds half of a surrogate pair.</summary>
    internal static string Whole(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1])) i++;
            else if (char.IsSurrogate(value[i]))
                throw Lone();
        }
        return value;
    }

    internal static StrictJsonException Lone() => new("lone_surrogate", "a string holds an unpaired surrogate");

    /// <summary>A <c>char</c> is one UTF-16 unit: a surrogate is half of a pair whatever follows it.</summary>
    private sealed class WholeChars : JsonConverter<char>
    {
        public override char Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetString() is [var c] ? c : throw new JsonException("not one character");

        public override void Write(Utf8JsonWriter writer, char value, JsonSerializerOptions options) =>
            writer.WriteStringValue(char.IsSurrogate(value) ? throw Lone() : value.ToString());

        public override void WriteAsPropertyName(Utf8JsonWriter writer, char value, JsonSerializerOptions options) =>
            writer.WritePropertyName(char.IsSurrogate(value) ? throw Lone() : value.ToString());
    }

    /// <summary>
    /// A <see cref="JsonNode"/> writes its keys and strings itself, past the converters: each is checked before the
    /// node is written.
    /// </summary>
    private sealed class WholeNodes : JsonConverterFactory
    {
        public override bool CanConvert(Type typeToConvert) => typeof(JsonNode).IsAssignableFrom(typeToConvert);

        public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options) =>
            (JsonConverter)Activator.CreateInstance(typeof(Node<>).MakeGenericType(typeToConvert))!;

        private sealed class Node<T> : JsonConverter<T> where T : JsonNode
        {
            public override T? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
                (T?)JsonNode.Parse(ref reader);

            public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
            {
                Check(value);
                value.WriteTo(writer, options);
            }
        }

        private static void Check(JsonNode? node)
        {
            switch (node)
            {
                case JsonObject members:
                    foreach (var (name, member) in members)
                    {
                        Whole(name);
                        Check(member);
                    }
                    break;
                case JsonArray items:
                    foreach (var item in items) Check(item);
                    break;
                case JsonValue value when value.TryGetValue<string>(out var text):
                    Whole(text);
                    break;
                case JsonValue value when value.TryGetValue<char>(out var c) && char.IsSurrogate(c):
                    throw Lone();
            }
        }
    }
}

using System.Buffers;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json;

namespace GenesisMesh;

internal sealed class Transport : IDisposable
{
    /// <summary>Statuses a retry may outlast: the NA is busy or an instance is down.</summary>
    private static readonly HashSet<int> RetryableStatus = [429, 502, 503, 504];

    /// <summary>Statuses that move the next attempt to another instance.</summary>
    private static readonly HashSet<int> FailoverStatus = [502, 503, 504];

    private const string LookupUnavailable = "na_public_key_unavailable";

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string[] _baseUrls;
    private int _active;
    private readonly ISigner? _signer;
    private readonly int _retryAttempts;
    private readonly TimeSpan _retryBaseDelay;
    private readonly KeyValuePair<string, string>[] _headers;
    private readonly object _audienceGate = new();
    private Task<string>? _audienceLookup;
    private volatile string? _audience;

    internal Transport(ClientOptions opts)
    {
        if (opts.BaseUrls is not null)
        {
            if (!string.IsNullOrEmpty(opts.BaseUrl))
                throw new ArgumentException("genesismesh: set BaseUrl or BaseUrls, not both", nameof(opts));
            if (opts.BaseUrls.Count == 0 || opts.BaseUrls.Any(u => !IsHttpUrl(u)))
                throw new ArgumentException("genesismesh: BaseUrls must give at least one http(s) URL", nameof(opts));
            _baseUrls = opts.BaseUrls.Select(u => u.TrimEnd('/')).ToArray();
        }
        else
        {
            if (!IsHttpUrl(opts.BaseUrl))
                throw new ArgumentException("genesismesh: BaseUrl must be an absolute http(s) URL, or set BaseUrls", nameof(opts));
            _baseUrls = [opts.BaseUrl.TrimEnd('/')];
        }

        var retry = opts.Retry ?? new RetrySettings();
        if (retry.Attempts is < 0 or > 10 || retry.BaseDelay < TimeSpan.Zero || retry.BaseDelay > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(opts), "genesismesh: Retry needs 0 to 10 attempts and a BaseDelay of 0 to 60 s");
        _retryAttempts = retry.Attempts;
        _retryBaseDelay = retry.BaseDelay;

        var timeout = opts.Timeout > TimeSpan.Zero ? opts.Timeout : TimeSpan.FromSeconds(10);
        _ownsHttp = opts.HttpClient is null;
        _http = opts.HttpClient
            ?? (opts.HttpHandler is not null
                ? new HttpClient(opts.HttpHandler, disposeHandler: false) { Timeout = timeout }
                // A signed request is for the NA it was built for: a redirect is not followed, so the request (its
                // signature, nonce and body) is never sent on to whatever origin a 3xx names.
                : new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }, disposeHandler: true) { Timeout = timeout });
        _headers = opts.Headers?.ToArray() ?? [];
        foreach (var (name, value) in _headers)
        {
            // Sent as they are with every request: what HTTP cannot carry, or what would stand in for a header of the
            // SDK's own, is refused here rather than sent (a line break in a value would add a header).
            if (name.Length == 0 || name.Any(c => !IsTokenChar(c)))
                throw new ArgumentException($"genesismesh: Headers names a header HTTP cannot carry ({JsonSerializer.Serialize(name)})", nameof(opts));
            if (AdminHeaders.Contains(name))
                throw new ArgumentException($"genesismesh: the header {name} is set by the SDK for each signed request", nameof(opts));
            if (name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"genesismesh: the header {name} describes a request's body, which the SDK writes", nameof(opts));
            if (value is null || value.Any(c => c is (< ' ' and not '\t') or > '~'))
                throw new ArgumentException($"genesismesh: the value of the header {name} must be visible ASCII, without line breaks", nameof(opts));
        }

        // A custom signer's key ID is checked when a request is signed: the signer may not have it yet.
        if (opts.Signer is null && !string.IsNullOrEmpty(opts.SigningKey) && !VisibleAscii(opts.KeyId))
            throw new ArgumentException("genesismesh: KeyId must be visible ASCII: it is sent as a header", nameof(opts));
        _signer = opts.Signer
            ?? (string.IsNullOrEmpty(opts.SigningKey) ? null : new SeedSigner(Auth.LoadSeed(opts.SigningKey), opts.KeyId ?? ""));
        _audience = string.IsNullOrEmpty(opts.Audience) ? null : opts.Audience;
    }

    /// <summary>The headers the SDK sets for each signed request, which <see cref="ClientOptions.Headers"/> cannot name.</summary>
    private static readonly HashSet<string> AdminHeaders =
        new(["X-Admin-Key-Id", "X-Admin-Signature", "X-Admin-Timestamp", "X-Admin-Nonce"], StringComparer.OrdinalIgnoreCase);

    private static bool VisibleAscii(string? value) => value is null || value.All(c => c is >= ' ' and <= '~');

    private static bool IsTokenChar(char c) =>
        c is (>= '0' and <= '9') or (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') || "!#$%&'*+-.^_`|~".Contains(c);

    private static bool IsHttpUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    /// <summary>Every configured NA endpoint, in preference order.</summary>
    internal IReadOnlyList<string> BaseUrls => _baseUrls;

    /// <summary>The endpoint requests go to now.</summary>
    internal string BaseUrl => Endpoint(Volatile.Read(ref _active));

    private string Endpoint(int position) => _baseUrls[(uint)position % (uint)_baseUrls.Length];

    /// <summary>
    /// Move past the endpoint at <paramref name="used"/>, the position a failed attempt was sent to. Attempts that
    /// failed at the same endpoint at the same time move once together; one that failed at an endpoint already left
    /// behind moves nothing.
    /// </summary>
    private void MoveFrom(int used)
    {
        if (_baseUrls.Length > 1) Interlocked.CompareExchange(ref _active, used + 1, used);
    }

    /// <summary>
    /// <paramref name="value"/> as one segment of a request path (1.8.0). A caller's ID goes into the path as given,
    /// so an ID that is empty, a dot segment, or holds '/', '\', '?', '#', '%' or a control character would sign and
    /// call another route: it is refused before anything is signed or sent.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="value"/> is not one path segment.</exception>
    internal static string PathSegment(string value, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value, paramName);
        if (value.Length == 0 || value is "." or ".."
            || value.Any(c => c is '/' or '\\' or '?' or '#' or '%' || char.IsControl(c)))
            throw new ArgumentException(
                $"genesismesh: {paramName} must be one path segment: not empty, \".\" or \"..\", and without '/', '\\', '?', '#', '%' or control characters",
                paramName);
        return value;
    }

    /// <summary>
    /// <paramref name="value"/> as the last segment of a request path (1.9.0): one <see cref="PathSegment"/> that does
    /// not start or end with white space. The URI drops white space at the end of the path, so the request would sign
    /// one path and send another.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="value"/> is not such a segment.</exception>
    internal static string LastPathSegment(string value, string paramName)
    {
        PathSegment(value, paramName);
        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]))
            throw new ArgumentException($"genesismesh: {paramName} must not start or end with white space", paramName);
        return value;
    }

    /// <summary>
    /// A resource ID as the tail of a request path (1.9.0): the NA serves such routes with the whole remaining path,
    /// so the ID's <c>/</c> separate segments, and each segment must pass <see cref="PathSegment"/>. An ID that starts
    /// or ends with white space is refused too: the URI drops white space at the end of the path, so the request would
    /// sign one path and send another.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="resourceId"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="resourceId"/> cannot be sent as a path.</exception>
    internal static string ResourcePath(string resourceId, string paramName)
    {
        ArgumentNullException.ThrowIfNull(resourceId, paramName);
        if (resourceId.Length > 0 && (char.IsWhiteSpace(resourceId[0]) || char.IsWhiteSpace(resourceId[^1])))
            throw new ArgumentException($"genesismesh: {paramName} must not start or end with white space", paramName);
        return string.Join('/', resourceId.Split('/').Select(segment => PathSegment(segment, paramName)));
    }

    /// <summary>
    /// The NA's public key for admin signatures, read once from /sovereign.json. Requests that need it at the same
    /// time share one lookup. A lookup that gets no answer, or a success whose body cannot be read, throws
    /// <see cref="NetworkException"/>; any other answer without the key throws <c>na_public_key_unavailable</c> with the
    /// answer's status, whether its body could be read or not. A failed lookup is tried again by the next request.
    /// </summary>
    private async Task<string> AudienceAsync(CancellationToken ct)
    {
        if (_audience is { } known) return known;
        Task<string> lookup;
        lock (_audienceGate)
        {
            // A lookup that has failed is never joined: the next request looks up anew, even when every request that
            // waited for it was cancelled first, or one resumes on another thread as it fails.
            lookup = _audienceLookup is { IsFaulted: false, IsCanceled: false } running ? running : _audienceLookup = LookupAsync();
        }
        try
        {
            return await lookup.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (GenesisMeshException e) when (lookup.IsFaulted)
        {
            // Each waiting request gets an exception of its own: one instance rethrown by several threads at once
            // would share, and garble, one stack trace.
            throw ErrorMapping.Copy(e);
        }
        catch (NetworkException e) when (lookup.IsFaulted)
        {
            throw e.Copy();
        }
    }

    /// <summary>
    /// One read of the NA's key from the active endpoint, bounded by the request timeout rather than one caller's
    /// cancellation, since several requests wait for it. An endpoint that does not answer, or answers 502, 503 or
    /// 504, is moved past.
    /// </summary>
    private async Task<string> LookupAsync()
    {
        var used = Volatile.Read(ref _active);
        int status;
        byte[] body;
        string? requestId = null;
        var unreadable = false;
        try
        {
            (status, body, requestId) = await GetAtAsync(Endpoint(used), "/sovereign.json", CancellationToken.None).ConfigureAwait(false);
        }
        catch (NetworkException e) when (e.Code == NetworkException.ResponseBodyUnreadable && e.AnswerStatus is < 200 or >= 300)
        {
            // An answer other than a success counts by its status, as the TypeScript SDK reads it: a 503 is moved past,
            // a 404 thrown.
            (status, body, unreadable) = (e.AnswerStatus, [], true);
        }
        catch (NetworkException)
        {
            // No answer, or a success whose body cannot be read: the key lookup carries no decision, and the request
            // waiting for it was not sent, so the endpoint is moved past.
            MoveFrom(used);
            throw;
        }
        string? key = null;
        try
        {
            using var doc = StrictJsonReader.Parse(StrictJsonReader.DecodeUtf8(body));
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("network_authority", out var authority)
                && authority.ValueKind == JsonValueKind.Object
                && authority.TryGetProperty("public_key", out var publicKey)
                && publicKey.ValueKind == JsonValueKind.String)
                key = publicKey.GetString();
        }
        catch (Exception e) when (e is JsonException or FormatException) { /* no key */ }
        if (status != 200 || string.IsNullOrEmpty(key))
        {
            if (FailoverStatus.Contains(status)) MoveFrom(used);
            var unavailable = ErrorMapping.ForStatus(status, LookupUnavailable,
                $"Could not read the NA public key from /sovereign.json (HTTP {status}{(unreadable ? ", its body could not be read" : "")})");
            unavailable.RequestId = requestId;
            throw unavailable;
        }
        _audience = key;
        return key;
    }

    /// <summary>A signed admin POST, sent again only when <paramref name="idempotent"/>.</summary>
    internal async Task<T> AdminPostAsync<T>(string path, object? body, bool idempotent, CancellationToken ct) =>
        Parse<T>(await SendAsync(new Spec(HttpMethod.Post, path, null, body, Admin: true, idempotent), ct).ConfigureAwait(false));

    internal Task<T> AdminPostAsync<T>(string path, object? body, CancellationToken ct = default) =>
        AdminPostAsync<T>(path, body, idempotent: false, ct);

    internal async Task AdminPostAsync(string path, object? body, CancellationToken ct = default) =>
        Parse<object?>(await SendAsync(new Spec(HttpMethod.Post, path, null, body, Admin: true, Idempotent: false), ct).ConfigureAwait(false));

    /// <summary>A signed admin GET (the NA verifies the signature over an empty body).</summary>
    internal async Task<T> AdminGetAsync<T>(string path, IReadOnlyDictionary<string, string>? query, CancellationToken ct) =>
        Parse<T>(await SendAsync(new Spec(HttpMethod.Get, path, query, null, Admin: true, Idempotent: true), ct).ConfigureAwait(false));

    /// <summary>A signed admin GET whose body is returned as text, such as an NDJSON export.</summary>
    internal async Task<string> AdminGetTextAsync(string path, IReadOnlyDictionary<string, string>? query, CancellationToken ct) =>
        Text(await SendAsync(new Spec(HttpMethod.Get, path, query, null, Admin: true, Idempotent: true), ct).ConfigureAwait(false));

    /// <summary>
    /// An unauthenticated POST, sent again only when <paramref name="idempotent"/>: every verification route, and
    /// <c>/disclosure/prove</c>, which reads no NA state, is.
    /// </summary>
    internal async Task<T> PublicPostAsync<T>(string path, object? body, bool idempotent, CancellationToken ct) =>
        Parse<T>(await SendAsync(new Spec(HttpMethod.Post, path, null, body, Admin: false, idempotent), ct).ConfigureAwait(false));

    internal Task<T> PublicGetAsync<T>(string path, CancellationToken ct = default) => PublicGetAsync<T>(path, retry: true, ct);

    /// <summary>An unauthenticated GET with a query (1.9.0).</summary>
    internal async Task<T> PublicGetAsync<T>(string path, IReadOnlyDictionary<string, string>? query, CancellationToken ct) =>
        Parse<T>(await SendAsync(new Spec(HttpMethod.Get, path, query, null, Admin: false, Idempotent: true), ct).ConfigureAwait(false));

    /// <summary>True when the client holds a signing key, so it can make admin requests (1.9.0).</summary>
    internal bool CanSign => _signer is not null;

    /// <summary>The key ID admin requests name (<see cref="ClientOptions.KeyId"/>, or the signer's); null without a signer.</summary>
    internal string? SignerKeyId => _signer?.KeyId;

    /// <summary>An unauthenticated GET; without <paramref name="retry"/>, failover only, as a probe needs.</summary>
    internal async Task<T> PublicGetAsync<T>(string path, bool retry, CancellationToken ct) =>
        Parse<T>(await SendAsync(new Spec(HttpMethod.Get, path, null, null, Admin: false, Idempotent: true, NoRetry: !retry), ct)
            .ConfigureAwait(false));

    /// <summary>An unauthenticated GET whose body is returned as text, for a caller that verifies it as received.</summary>
    internal async Task<string> PublicGetTextAsync(string path, CancellationToken ct) =>
        Text(await SendAsync(new Spec(HttpMethod.Get, path, null, null, Admin: false, Idempotent: true), ct).ConfigureAwait(false));

    /// <summary>
    /// An unauthenticated GET to one endpoint, without failover or retries: its status, and the body read as
    /// <typeparamref name="T"/> when the status is 200, or the error's <c>details</c> otherwise (undefined when it
    /// sent none).
    /// </summary>
    /// <exception cref="JsonException">A 200 answer whose body is not strict JSON.</exception>
    internal async Task<(int Status, T? Body, JsonElement Details)> PublicGetAtAsync<T>(string baseUrl, string path, CancellationToken ct)
    {
        var (status, bytes, _) = await GetAtAsync(baseUrl.TrimEnd('/'), path, ct).ConfigureAwait(false);
        if (status == 200)
        {
            var text = StrictJsonReader.DecodeUtf8(bytes);
            StrictJsonReader.Check(text);
            return (status, JsonSerializer.Deserialize<T>(text, Auth.SerializerOptions), default);
        }
        try
        {
            using var doc = StrictJsonReader.Parse(StrictJsonReader.DecodeUtf8(bytes));
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("details", out var details))
                return (status, default, details.Clone());
        }
        catch (JsonException) { /* an answer without details */ }
        return (status, default, default);
    }

    /// <summary><paramref name="value"/> as JSON, as request bodies are written.</summary>
    internal static JsonElement ToElement(object value) => JsonSerializer.SerializeToElement(value, Auth.SerializerOptions);

    /// <summary><paramref name="element"/> read as <typeparamref name="T"/>, as responses are read.</summary>
    internal static T? Read<T>(JsonElement element) => element.Deserialize<T>(Auth.SerializerOptions);

    /// <summary>
    /// A success answer kept as it came, read as the route's result: an answer that is not an object of that type is
    /// one this SDK cannot read (<see cref="NetworkException.ResponseBodyUnreadable"/>), as in <see cref="Parse{T}"/>.
    /// </summary>
    internal static T ReadResult<T>(JsonElement answer)
        where T : class
    {
        if (answer.ValueKind != JsonValueKind.Object)
            throw new NetworkException($"the answer is not what the route returns (JSON {answer.ValueKind})", null,
                connectFailed: false, NetworkException.ResponseBodyUnreadable);
        try
        {
            return Read<T>(answer) ?? throw new JsonException("null");
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException or NotSupportedException)
        {
            throw new NetworkException($"the answer is not what the route returns ({e.Message})", e,
                connectFailed: false, NetworkException.ResponseBodyUnreadable);
        }
    }

    /// <summary>One request: <paramref name="NoRetry"/> sends an idempotent request without <see cref="ClientOptions.Retry"/>, failover kept.</summary>
    private readonly record struct Spec(
        HttpMethod Method, string Path, IReadOnlyDictionary<string, string>? Query, object? Body, bool Admin, bool Idempotent,
        bool NoRetry = false)
    {
        /// <summary>The body as sent: written once (<see cref="Whole(Spec)"/>), for every attempt.</summary>
        public byte[]? Json { get; init; }
    }

    private sealed record Answer(int Status, byte[] Body, TimeSpan? RetryAfter, string? RequestId = null)
    {
        public bool Ok => Status is >= 200 and < 300;
    }

    /// <summary>
    /// One request with failover and retries. An idempotent request may try every other endpoint once, plus the
    /// configured retries with backoff. Any other request moves to another endpoint only when it was never sent;
    /// after any other failure it is not sent again, and the next request starts at another endpoint.
    /// </summary>
    private async Task<Answer> SendAsync(Spec spec, CancellationToken ct)
    {
        spec = Whole(spec);
        var failovers = _baseUrls.Length - 1;
        var retries = spec.Idempotent && !spec.NoRetry ? _retryAttempts : 0;
        var failoversLeft = failovers;
        var retriesUsed = 0;
        while (true)
        {
            Answer? answer = null;
            Exception? error = null;
            int? used = null;
            try
            {
                var headers = spec.Admin ? await SignAsync(spec, ct).ConfigureAwait(false) : null;
                // Read after the key lookup, which may have moved past a down instance.
                used = Volatile.Read(ref _active);
                answer = await AttemptAsync(spec, headers, Endpoint(used.Value), ct).ConfigureAwait(false);
            }
            catch (NetworkException e)
            {
                error = e;
            }
            catch (GenesisMeshException e) when (e.Code == LookupUnavailable && RetryableStatus.Contains(e.Status))
            {
                // The NA's key could not be read from a busy or down instance: the request was never sent.
                error = e;
            }
            var status = answer?.Status ?? (error as GenesisMeshException)?.Status;
            var failoverWorthy = error is NetworkException || (status is { } s && FailoverStatus.Contains(s));
            // A failed key lookup has moved past its endpoint already.
            if (failoverWorthy && used is { } position) MoveFrom(position);
            // A request that may have reached an instance is sent elsewhere only when it is idempotent; one that was
            // never sent can always move on.
            var mayMove = spec.Idempotent || (error is NetworkException network ? network.ConnectFailed : error is not null);
            if (failoverWorthy && mayMove && failoversLeft > 0)
            {
                failoversLeft--;
                continue;
            }
            var retryable = error is NetworkException || (status is { } r && RetryableStatus.Contains(r));
            if (retryable && retriesUsed < retries)
            {
                await Task.Delay(Backoff(retriesUsed), ct).ConfigureAwait(false);
                retriesUsed++;
                failoversLeft = failovers;
                continue;
            }
            if (error is not null) ExceptionDispatchInfo.Throw(error);
            return answer!;
        }
    }

    /// <summary>
    /// The request with its body written once (<see cref="Spec.Json"/>), and for a signed request read back as the
    /// JSON that is signed. System.Text.Json writes half of a surrogate pair as U+FFFD, so the NA would act on another
    /// value than the caller passed: such a string in the path, the query or the body is refused
    /// (<c>lone_surrogate</c>) before anything is signed.
    /// </summary>
    private static Spec Whole(Spec spec)
    {
        WholeStrings.Whole(spec.Path);
        foreach (var (name, value) in spec.Query ?? EmptyQuery)
        {
            WholeStrings.Whole(name);
            WholeStrings.Whole(value);
        }
        if (spec.Body is null) return spec;
        if (spec.Body is JsonElement element) return spec with { Json = JsonSerializer.SerializeToUtf8Bytes(element) };
        var json = JsonSerializer.SerializeToUtf8Bytes(spec.Body, spec.Body.GetType(), WholeStrings.Options);
        return spec with { Json = json, Body = spec.Admin ? JsonSerializer.Deserialize<JsonElement>(json) : spec.Body };
    }

    private static readonly IReadOnlyDictionary<string, string> EmptyQuery = new Dictionary<string, string>();

    private TimeSpan Backoff(int attempt)
    {
        var delay = _retryBaseDelay.TotalMilliseconds * Math.Pow(2, attempt);
        return TimeSpan.FromMilliseconds(Math.Min(delay, 60_000));
    }

    /// <summary>The admin headers of one attempt, signed afresh, after the NA's key is known.</summary>
    private async Task<AdminHeaders> SignAsync(Spec spec, CancellationToken ct)
    {
        if (_signer is null)
            throw new InvalidOperationException($"genesismesh: signing key required for admin route {spec.Path}");
        // Sent empty, the NA would refuse the request as one from no key: 401, with nothing wrong with the key.
        if (string.IsNullOrEmpty(_signer.KeyId))
            throw new InvalidOperationException($"genesismesh: a signing key needs a key ID (ClientOptions.KeyId) for admin route {spec.Path}");
        if (!VisibleAscii(_signer.KeyId))
            throw new InvalidOperationException("genesismesh: the signer's key ID must be visible ASCII: it is sent as a header");
        string audience;
        try
        {
            audience = await AudienceAsync(ct).ConfigureAwait(false);
        }
        catch (NetworkException e)
        {
            // The request itself was not sent, so it may move to another instance, idempotent or not.
            throw new NetworkException($"{spec.Method} {spec.Path} not sent: {e.Message}", e, connectFailed: true);
        }
        var query = spec.Query?.ToDictionary(p => p.Key, p => (IReadOnlyList<string>)[p.Value]);
        var signed = new AdminRequest(spec.Method.Method, spec.Path, audience,
            spec.Method == HttpMethod.Get ? null : spec.Body, query);
        return await Auth.BuildAdminHeadersAsync(signed, _signer, cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>One request to <paramref name="baseUrl"/>.</summary>
    private async Task<Answer> AttemptAsync(Spec spec, AdminHeaders? admin, string baseUrl, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(spec.Method, baseUrl + PathWithQuery(spec.Path, spec.Query));
        foreach (var (name, value) in _headers) req.Headers.TryAddWithoutValidation(name, value);
        if (admin is not null)
        {
            req.Headers.Add("X-Admin-Key-Id", admin.KeyId);
            req.Headers.Add("X-Admin-Signature", admin.Signature);
            req.Headers.Add("X-Admin-Timestamp", admin.Timestamp);
            req.Headers.Add("X-Admin-Nonce", admin.Nonce);
        }

        if (spec.Json is { } json)
        {
            req.Content = new ByteArrayContent(json);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        }

        var started = Stopwatch.GetTimestamp();
        using var resp = await SendOnceAsync(req, ct).ConfigureAwait(false);
        RefuseRedirect(req, resp);
        // The bytes, so a body that is not UTF-8 is refused rather than repaired.
        var bytes = await BodyAsync(req, resp, started, ct).ConfigureAwait(false);
        return new Answer((int)resp.StatusCode, bytes, RetryAfter(resp.Headers.RetryAfter), RequestIdOf(resp));
    }

    /// <summary>The answer's <c>X-Request-ID</c>, null when it has none.</summary>
    private static string? RequestIdOf(HttpResponseMessage resp) =>
        resp.Headers.TryGetValues("X-Request-ID", out var ids) && ids.FirstOrDefault() is { Length: > 0 } id ? id : null;

    /// <summary>An unauthenticated GET to one endpoint: its status, body bytes and request ID.</summary>
    private async Task<(int Status, byte[] Body, string? RequestId)> GetAtAsync(string baseUrl, string path, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, baseUrl + path);
        foreach (var (name, value) in _headers) req.Headers.TryAddWithoutValidation(name, value);
        var started = Stopwatch.GetTimestamp();
        using var resp = await SendOnceAsync(req, ct).ConfigureAwait(false);
        RefuseRedirect(req, resp);
        return ((int)resp.StatusCode, await BodyAsync(req, resp, started, ct).ConfigureAwait(false), RequestIdOf(resp));
    }

    /// <summary>The code of the exception for an answer that is a redirect, which the client does not follow.</summary>
    internal const string UnexpectedRedirect = "unexpected_redirect";

    /// <summary>
    /// Throws for a redirect (301, 302, 303, 307, 308), before its body is read: whatever it says, it is not the
    /// NA's answer to the request. The exception names where it pointed.
    /// </summary>
    private static void RefuseRedirect(HttpRequestMessage req, HttpResponseMessage resp)
    {
        if ((int)resp.StatusCode is not (301 or 302 or 303 or 307 or 308)) return;
        var location = resp.Headers.Location is { } to ? $" to {to.OriginalString}" : "";
        throw new GenesisMeshException((int)resp.StatusCode, UnexpectedRedirect,
            $"{req.Method} {req.RequestUri?.AbsolutePath} was answered with a redirect{location}; redirects are not followed")
        {
            RequestId = RequestIdOf(resp),
        };
    }

    /// <summary>
    /// The body of an answer, read within what is left of the request timeout and at most the client's
    /// <see cref="HttpClient.MaxResponseContentBufferSize"/>, as a buffered read takes it (1.9.0). A body cut off,
    /// stalled or too large is a <see cref="NetworkException"/> of code
    /// <see cref="NetworkException.ResponseBodyUnreadable"/>: the NA answered, and may have acted or decided, so it is
    /// told from a request that got no answer.
    /// </summary>
    private async Task<byte[]> BodyAsync(HttpRequestMessage req, HttpResponseMessage resp, long started, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (_http.Timeout != Timeout.InfiniteTimeSpan)
            deadline.CancelAfter(TimeSpan.FromTicks(Math.Max(0, (_http.Timeout - Stopwatch.GetElapsedTime(started)).Ticks)));
        try
        {
            return await ReadAsync(resp.Content, _http.MaxResponseContentBufferSize, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw; // the caller cancelled; not a network error
        }
        catch (Exception e)
        {
            var why = e is OperationCanceledException ? "its body did not arrive within the request timeout" : "its body could not be read: " + e.Message;
            throw new NetworkException($"{req.Method} {req.RequestUri?.AbsolutePath} answered {(int)resp.StatusCode}, but {why}",
                e, connectFailed: false, NetworkException.ResponseBodyUnreadable, (int)resp.StatusCode);
        }
    }

    /// <summary>The bytes of <paramref name="content"/>; a body over <paramref name="max"/> bytes is refused.</summary>
    private static async Task<byte[]> ReadAsync(HttpContent content, long max, CancellationToken ct)
    {
        if (content.Headers.ContentLength > max) throw TooLarge(max);
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var bytes = new MemoryStream();
        var chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int read;
            while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (bytes.Length + read > max) throw TooLarge(max);
                bytes.Write(chunk, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
        return bytes.ToArray();
    }

    private static HttpRequestException TooLarge(long max) =>
        new($"the body is larger than the client's MaxResponseContentBufferSize, {max} bytes");

    /// <summary>
    /// Sends <paramref name="req"/> and returns once the answer's headers are in (1.9.0): its body is read apart
    /// (<see cref="BodyAsync"/>), so an answer whose body cannot be read is told from no answer.
    /// </summary>
    private async Task<HttpResponseMessage> SendOnceAsync(HttpRequestMessage req, CancellationToken ct)
    {
        try
        {
            return await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw; // 1.8.0: the caller cancelled; not a network error
        }
        catch (HttpRequestException e)
        {
            throw new NetworkException($"{req.Method} {req.RequestUri?.AbsolutePath} failed: {e.Message}", e, ConnectFailed(e));
        }
        catch (OperationCanceledException e)
        {
            // The timeout, or a cancellation the caller did not ask for, such as CancelPendingRequests on their own
            // client: the request may have reached the NA.
            throw new NetworkException(e);
        }
    }

    /// <summary>True when no connection was made, so the request was never sent.</summary>
    private static bool ConnectFailed(HttpRequestException e) =>
        e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError
        || e.InnerException is SocketException
        {
            SocketErrorCode: SocketError.ConnectionRefused or SocketError.HostNotFound or SocketError.HostUnreachable
                or SocketError.NetworkUnreachable or SocketError.TryAgain,
        };

    /// <summary>The wait a <c>Retry-After</c> header names, as a delay or a date; null without one.</summary>
    internal static TimeSpan? RetryAfter(RetryConditionHeaderValue? header, DateTimeOffset? now = null)
    {
        if (header?.Delta is { } delta) return delta;
        if (header?.Date is { } date)
        {
            var wait = date - (now ?? DateTimeOffset.UtcNow);
            return wait > TimeSpan.Zero ? TimeSpan.FromSeconds(Math.Ceiling(wait.TotalSeconds)) : TimeSpan.Zero;
        }
        return null;
    }

    private static string PathWithQuery(string path, IReadOnlyDictionary<string, string>? query) =>
        query is null || query.Count == 0
            ? path
            : path + "?" + string.Join('&', query.Select(p => Uri.EscapeDataString(p.Key) + "=" + Uri.EscapeDataString(p.Value)));

    private static T Parse<T>(Answer answer)
    {
        if (!answer.Ok)
            throw ErrorMapping.Parse(answer.Status, Encoding.UTF8.GetString(answer.Body), answer.RetryAfter, answer.RequestId);
        var raw = StrictJsonReader.DecodeUtf8(answer.Body);
        var empty = string.IsNullOrWhiteSpace(raw);

        // A call without a result takes a success without a body. One with a body must be the NA's: strict JSON, and
        // not an error under a success status (an HTML page or an error envelope a proxy answered is not "done").
        if (typeof(T) == typeof(object))
        {
            if (!empty)
            {
                StrictJsonReader.Check(raw);
                RefuseErrorEnvelope(raw, answer.Status);
            }
            return default!;
        }

        // A call with a result needs one: a success without a body, with `null`, with an error envelope or with JSON
        // of another shape is an answer this SDK cannot read. The NA answered, and may have acted.
        if (empty) throw Unread(answer.Status, "the answer has no body");
        // v1.2.0: refuse JSON every implementation would not read alike.
        StrictJsonReader.Check(raw);
        RefuseErrorEnvelope(raw, answer.Status);
        try
        {
            return JsonSerializer.Deserialize<T>(raw, Auth.SerializerOptions) ?? throw Unread(answer.Status, "the answer is null");
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException or NotSupportedException)
        {
            throw Unread(answer.Status, $"the answer is not what the route returns ({e.Message})", e);
        }
    }

    /// <summary>The exception for a success answer this SDK cannot read as what the route returns.</summary>
    private static NetworkException Unread(int status, string detail, Exception? inner = null) =>
        new($"HTTP {status}: {detail}", inner, connectFailed: false, NetworkException.ResponseBodyUnreadable, status);

    /// <summary>Throws for the NA's error envelope (<c>{"error":{"code":...}}</c>) under a success status.</summary>
    private static void RefuseErrorEnvelope(string raw, int status)
    {
        using var document = JsonDocument.Parse(raw);
        if (document.RootElement.ValueKind == JsonValueKind.Object
            && document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
            && error.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String)
            throw Unread(status, $"a success status carries the error {code.GetString()}");
    }

    private static string Text(Answer answer)
    {
        if (!answer.Ok)
            throw ErrorMapping.Parse(answer.Status, Encoding.UTF8.GetString(answer.Body), answer.RetryAfter, answer.RequestId);
        return StrictJsonReader.DecodeUtf8(answer.Body);
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}

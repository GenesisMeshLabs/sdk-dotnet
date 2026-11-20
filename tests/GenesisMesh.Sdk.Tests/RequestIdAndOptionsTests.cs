using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using GenesisMesh;
using Xunit;

namespace GenesisMesh.Tests;

/// <summary>
/// What an error says of its request, the options checked when a client is built, and strings that JSON cannot
/// carry whole.
/// </summary>
public class RequestIdAndOptionsTests
{
    private const string A = "http://na-a:8443";

    private static HttpResponseMessage Json(int status, string body) =>
        new((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static GenesisMeshClient Client(Func<HttpRequestMessage, HttpResponseMessage> answer, Action<ClientOptions>? configure = null)
    {
        var options = new ClientOptions
        {
            BaseUrl = A,
            SigningKey = TestHelpers.ZeroSeedB64,
            KeyId = "ops",
            Audience = "TEST",
            HttpHandler = new FuncHandler(answer),
        };
        configure?.Invoke(options);
        return new GenesisMeshClient(options);
    }

    // ── The request ID ────────────────────────────────────────────────────────

    [Fact]
    public async Task AnErrorCarriesTheRequestIdOfItsBody()
    {
        using var gm = Client(_ => Json(400, """{"error":{"code":"invalid_input","message":"m","request_id":"req-123"}}"""));
        var error = await Assert.ThrowsAsync<BadRequestException>(() => gm.EvidenceStore.Status());
        Assert.Equal("req-123", error.RequestId);
        Assert.Equal("invalid_input", error.Code);
    }

    [Fact]
    public async Task AnErrorWithoutOneInItsBodyCarriesTheHeaders()
    {
        using var gm = Client(_ =>
        {
            var answer = Json(502, "<html>Bad Gateway</html>");
            answer.Headers.Add("X-Request-ID", "gw-7");
            return answer;
        });
        var error = await Assert.ThrowsAsync<ServerException>(() => gm.EvidenceStore.Status());
        Assert.Equal("gw-7", error.RequestId);

        // The body's ID is the NA's own: it comes first.
        using var both = Client(_ =>
        {
            var answer = Json(400, """{"error":{"code":"c","message":"m","request_id":"na-1"}}""");
            answer.Headers.Add("X-Request-ID", "gw-7");
            return answer;
        });
        Assert.Equal("na-1", (await Assert.ThrowsAsync<BadRequestException>(() => both.EvidenceStore.Status())).RequestId);

        using var none = Client(_ => Json(400, """{"error":{"code":"c","message":"m"}}"""));
        Assert.Null((await Assert.ThrowsAsync<BadRequestException>(() => none.EvidenceStore.Status())).RequestId);
    }

    [Theory]
    // An NA error without an ID of its own, or with an empty one, carries the header's.
    [InlineData("""{"error":{"code":"c","message":"m"}}""", "gw-7", "gw-7")]
    [InlineData("""{"error":{"code":"c","message":"m","request_id":""}}""", "gw-7", "gw-7")]
    [InlineData("""{"error":{"code":"c","message":"m","request_id":""}}""", null, null)]
    [InlineData("""{"error":{"code":"c","message":"m"}}""", "", null)]
    public async Task AnNaErrorWithoutAnIdOfItsOwnCarriesTheHeaders(string body, string? header, string? expected)
    {
        using var gm = Client(_ =>
        {
            var answer = Json(400, body);
            if (header is not null) answer.Headers.TryAddWithoutValidation("X-Request-ID", header);
            return answer;
        });
        Assert.Equal(expected, (await Assert.ThrowsAsync<BadRequestException>(() => gm.EvidenceStore.Status())).RequestId);
    }

    [Fact]
    public void ACopyOfAnErrorKeepsItsRequestIdAndDetailsOfAnyKind()
    {
        var error = ErrorMapping.Parse(409, """{"error":{"code":"c","message":"m","request_id":"r-1","details":[1,2]}}""", TimeSpan.FromSeconds(3));
        Assert.Equal(JsonValueKind.Array, error.Details.ValueKind);
        var copy = ErrorMapping.Copy(error);
        Assert.NotSame(error, copy);
        Assert.Equal(("r-1", "c", 409, TimeSpan.FromSeconds(3), "[1,2]"),
            (copy.RequestId, copy.Code, copy.Status, copy.RetryAfter, copy.Details.GetRawText()));
    }

    [Fact]
    public async Task ARedirectAndAFailedKeyLookupCarryTheRequestIdOfTheirAnswer()
    {
        using var redirected = Client(_ =>
        {
            var answer = new HttpResponseMessage(HttpStatusCode.Found);
            answer.Headers.Location = new Uri("http://elsewhere/");
            answer.Headers.Add("X-Request-ID", "edge-1");
            return answer;
        });
        var redirect = await Assert.ThrowsAsync<GenesisMeshException>(() => redirected.Health.Status());
        Assert.Equal((Transport.UnexpectedRedirect, "edge-1"), (redirect.Code, redirect.RequestId));

        using var lookup = Client(_ =>
        {
            var answer = Json(404, """{"error":{"code":"not_found","message":"m"}}""");
            answer.Headers.Add("X-Request-ID", "edge-2");
            return answer;
        }, o => o.Audience = null);
        var unavailable = await Assert.ThrowsAsync<NotFoundException>(() => lookup.EvidenceStore.Status());
        Assert.Equal(("na_public_key_unavailable", "edge-2"), (unavailable.Code, unavailable.RequestId));
    }

    [Theory]
    [InlineData("""{"error":{"code":5,"message":"m","request_id":"r","details":{"a":1}}}""", "", "m", "r", true)]
    [InlineData("""{"error":{"code":"c","message":["m"],"request_id":7,"details":{"a":1}}}""", "c", null, null, true)]
    [InlineData("""{"error":"no"}""", "", null, null, false)]
    [InlineData("""[1]""", "", null, null, false)]
    [InlineData("""not json""", "", null, null, false)]
    public void EachFieldOfAnErrorIsReadOnItsOwn(string body, string code, string? message, string? requestId, bool details)
    {
        var error = ErrorMapping.Parse(400, body);
        Assert.Equal(code, error.Code);
        Assert.Equal(message ?? body, error.Detail);
        Assert.Equal(requestId, error.RequestId);
        Assert.Equal(details, error.Details.ValueKind == JsonValueKind.Object);
    }

    // ── Options ───────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("X-Trace", "a\r\nInjected: 1")]
    [InlineData("X-Trace", "a\nb")]
    [InlineData("X-Trace", "a\0b")]
    [InlineData("X-Trace", "café")]
    [InlineData("X Trace", "a")]
    [InlineData("X-Trace:", "a")]
    [InlineData("", "a")]
    [InlineData("X-Admin-Key-Id", "evil")]
    [InlineData("x-admin-signature", "evil")]
    [InlineData("X-Admin-Timestamp", "evil")]
    [InlineData("X-ADMIN-NONCE", "evil")]
    [InlineData("Content-Type", "text/plain")]
    [InlineData("content-length", "0")]
    public void AHeaderHttpCannotCarryOrTheSdkSetsIsRefusedWhenTheClientIsBuilt(string name, string value)
    {
        var error = Assert.Throws<ArgumentException>(() =>
            Client(_ => Json(200, "{}"), o => o.Headers = new Dictionary<string, string> { [name] = value }));
        Assert.StartsWith("genesismesh:", error.Message);
    }

    [Fact]
    public async Task HeadersHttpCanCarryAreSent()
    {
        string? seen = null;
        using var gm = Client(req =>
        {
            seen = string.Join(",", req.Headers.GetValues("X-Request-ID")) + "|" + string.Join(",", req.Headers.GetValues("x!#$%&'*+-.^_`|~9"));
            return Json(200, """{"status":"healthy","network":"n"}""");
        }, o => o.Headers = new Dictionary<string, string> { ["X-Request-ID"] = "mine 1\t~", ["x!#$%&'*+-.^_`|~9"] = "" });
        await gm.Health.Status();
        Assert.Equal("mine 1\t~|", seen);
    }

    [Theory]
    [InlineData("ops\nX: 1")]
    [InlineData("ops\0")]
    [InlineData("clé")]
    public void AKeyIdThatCannotBeAHeaderIsRefusedWhenTheClientIsBuilt(string keyId)
    {
        Assert.Throws<ArgumentException>(() => Client(_ => Json(200, "{}"), o => o.KeyId = keyId));
    }

    [Fact]
    public async Task AnotherXAdminHeaderIsSent()
    {
        string? seen = null;
        using var gm = Client(req =>
        {
            seen = string.Join(",", req.Headers.GetValues("X-Admin-Trace"));
            return Json(200, """{"status":"healthy","network":"n"}""");
        }, o => o.Headers = new Dictionary<string, string> { ["X-Admin-Trace"] = "t-1" });
        await gm.Health.Status();
        Assert.Equal("t-1", seen);
    }

    /// <summary>A signer that has its key ID only once it is asked to sign, and counts the reads of it.</summary>
    private sealed class LateSigner(string keyId) : ISigner
    {
        public int Reads { get; private set; }

        public string KeyId
        {
            get
            {
                Reads++;
                return keyId;
            }
        }

        public ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
            new(new byte[64]);
    }

    [Fact]
    public async Task ACustomSignersKeyIdIsCheckedWhenARequestIsSigned()
    {
        var sent = 0;
        var signer = new LateSigner("ops\nX: 1");
        using var gm = Client(_ => { sent++; return Json(200, "{}"); }, o => { o.SigningKey = null; o.KeyId = null; o.Signer = signer; });
        Assert.Equal(0, signer.Reads);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => gm.EvidenceStore.Status());
        Assert.Contains("visible ASCII", error.Message);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task ASigningClientWithoutAKeyIdSendsNoAdminRequest()
    {
        var sent = 0;
        using var gm = Client(_ => { sent++; return Json(200, "{}"); }, o => o.KeyId = null);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => gm.EvidenceStore.Status());
        Assert.Contains("key ID", error.Message);
        Assert.Equal(0, sent);
    }

    // ── Strings JSON cannot carry whole ───────────────────────────────────────

    [Fact]
    public async Task HalfASurrogatePairIsRefusedBeforeAnythingIsSignedOrSent()
    {
        var sent = 0;
        using var gm = Client(_ => { sent++; return Json(200, "{}"); });
        const string cut = "node-\uD83D-x";

        var body = await Assert.ThrowsAsync<StrictJsonException>(() => gm.Attestation.Issue(
            new Dictionary<string, object?> { ["subject_id"] = cut, ["roles"] = new[] { "role:client" }, ["validity_hours"] = 1 }));
        Assert.Equal("lone_surrogate", body.Reason);
        var key = await Assert.ThrowsAsync<StrictJsonException>(() => gm.Attestation.Issue(
            new Dictionary<string, object?> { [cut] = "x" }));
        Assert.Equal("lone_surrogate", key.Reason);
        var query = await Assert.ThrowsAsync<StrictJsonException>(() => gm.Attestation.List(new ListAttestationsParams { SubjectId = cut }));
        Assert.Equal("lone_surrogate", query.Reason);
        var path = await Assert.ThrowsAsync<StrictJsonException>(() => gm.Attestation.Get("att-\uDC00"));
        Assert.Equal("lone_surrogate", path.Reason);
        Assert.Equal(0, sent);
    }

    private sealed class WithChar
    {
        public char Mark { get; init; }
    }

    public static TheoryData<string, object> NodesAndChars() => new()
    {
        { "a node's string", new JsonObject { ["subject_id"] = "node-\uD83D-x" } },
        { "a node's key", new JsonObject { ["node-\uD83D-x"] = 1 } },
        { "a node in an array", new JsonArray(new JsonObject { ["a"] = new JsonArray("ok", "\uDC00") }) },
        { "a node's char", new JsonObject { ["c"] = JsonValue.Create('\uD83D') } },
        { "a node inside a dictionary", new Dictionary<string, object?> { ["context"] = new JsonObject { ["k"] = "\uDFFF" } } },
        { "a char property", new WithChar { Mark = '\uDC00' } },
        { "a char key", new Dictionary<char, int> { ['\uD800'] = 1 } },
        { "a char array", new[] { 'a', '\uD800' } },
    };

    [Theory]
    [MemberData(nameof(NodesAndChars))]
    public async Task HalfASurrogatePairIsRefusedInNodesAndChars_OnSignedAndUnsignedRoutes(string what, object body)
    {
        var sent = 0;
        using var transport = new Transport(new ClientOptions
        {
            BaseUrl = A,
            SigningKey = TestHelpers.ZeroSeedB64,
            KeyId = "ops",
            Audience = "TEST",
            HttpHandler = new FuncHandler(_ => { sent++; return Json(200, "{}"); }),
        });
        var signed = await Assert.ThrowsAsync<StrictJsonException>(() => transport.AdminPostAsync<JsonElement>("/admin/x", body, idempotent: false, default));
        var unsigned = await Assert.ThrowsAsync<StrictJsonException>(() => transport.PublicPostAsync<JsonElement>("/x", body, idempotent: false, default));
        Assert.Equal(("lone_surrogate", "lone_surrogate", 0), (signed.Reason, unsigned.Reason, sent));
        Assert.NotEmpty(what);
    }

    [Fact]
    public async Task NodesAndCharsThatAreWholeAreSentAsTheyAre()
    {
        var bodies = new List<string>();
        using var transport = new Transport(new ClientOptions
        {
            BaseUrl = A,
            SigningKey = TestHelpers.ZeroSeedB64,
            KeyId = "ops",
            Audience = "TEST",
            HttpHandler = new FuncHandler(req =>
            {
                Assert.Equal("application/json; charset=utf-8", req.Content!.Headers.ContentType!.ToString());
                bodies.Add(req.Content.ReadAsStringAsync().Result);
                return Json(200, "{}");
            }),
        });
        var body = new Dictionary<string, object?>
        {
            ["node"] = new JsonObject { ["😀"] = new JsonArray("a", 1, JsonValue.Create('é')) },
            ["mark"] = new WithChar { Mark = 'x' },
        };
        await transport.AdminPostAsync<JsonElement>("/admin/x", body, idempotent: false, default);
        await transport.PublicPostAsync<JsonElement>("/x", body, idempotent: false, default);
        Assert.Equal(2, bodies.Count);
        foreach (var sent in bodies)
        {
            using var doc = JsonDocument.Parse(sent);
            var items = doc.RootElement.GetProperty("node").GetProperty("😀");
            Assert.Equal(("a", 1, "é"), (items[0].GetString(), items[1].GetInt32(), items[2].GetString()));
            Assert.Equal("x", doc.RootElement.GetProperty("mark").GetProperty("Mark").GetString());
        }
        // The body is written once: a signed request sends what it signed, an unsigned one the same JSON.
        Assert.Equal(bodies[0], bodies[1]);
    }

    [Fact]
    public async Task AWholePairAndTheReplacementCharacterItselfAreSentAsTheyAre()
    {
        string? body = null;
        using var transport = new Transport(new ClientOptions
        {
            BaseUrl = A,
            SigningKey = TestHelpers.ZeroSeedB64,
            KeyId = "ops",
            Audience = "TEST",
            HttpHandler = new FuncHandler(req =>
            {
                body = req.Content?.ReadAsStringAsync().Result;
                return Json(200, "{}");
            }),
        });
        await transport.AdminPostAsync<JsonElement>("/admin/x", new Dictionary<string, object?> { ["a"] = "😀 �" }, default);
        using var sent = JsonDocument.Parse(body!);
        Assert.Equal("😀 �", sent.RootElement.GetProperty("a").GetString());
    }

    // ── A context's size is the NA's to judge ─────────────────────────────────

    [Fact]
    public async Task AContextOverTheMetadataLimitIsSentAndTheNasAnswerReturned()
    {
        var sent = 0;
        using var gm = Client(_ =>
        {
            sent++;
            return Json(400, """{"error":{"code":"invalid_context","message":"too large","details":{"max_bytes":65536}}}""");
        });
        var request = new EvaluateRequest
        {
            AttestationId = "att-1",
            RequestedCapability = "read",
            Context = new EvaluationContext { RequestParameters = new Dictionary<string, object?> { ["note"] = string.Concat(Enumerable.Repeat("word ", 4000)) } },
        };
        var error = await Assert.ThrowsAsync<BadRequestException>(() => gm.Boundary.Evaluate(request));
        Assert.Equal("invalid_context", error.Code);
        Assert.Equal(1, sent);

        // Secret material is still refused here, unsent.
        request.Context = new EvaluationContext { RequestParameters = new Dictionary<string, object?> { ["password"] = "x" } };
        await Assert.ThrowsAsync<SecretMaterialException>(() => gm.Boundary.Evaluate(request));
        Assert.Equal(1, sent);
    }

    // ── Remediation state on a judgement and a change ─────────────────────────

    [Fact]
    public void AJudgementAndAChangeKeepTheirRemediationState()
    {
        var judgement = JsonSerializer.Deserialize<JudgementSubmission>(
            """{"status":"judged","entry_digest":"ab","remediation":{"state":"remediation_due","subject_id":"obs-1"}}""", Auth.SerializerOptions)!;
        Assert.Equal("remediation_due", judgement.Remediation?.State);

        var changes = JsonSerializer.Deserialize<ResourceChanges>(
            """{"changes":[{"store_sequence":4,"kind":"observation","remediation":{"state":"review_open"}},{"store_sequence":5,"kind":"execution"}]}""",
            Auth.SerializerOptions)!;
        Assert.Equal("review_open", changes.Changes[0].Remediation?.State);
        Assert.Null(changes.Changes[1].Remediation);
        // Written back, a change without one names none.
        Assert.DoesNotContain("remediation", JsonSerializer.Serialize(changes.Changes[1], Auth.SerializerOptions));
    }
}

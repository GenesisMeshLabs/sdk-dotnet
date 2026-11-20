using System.Net;
using System.Text;
using System.Text.Json;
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
        Assert.Equal(0, sent);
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

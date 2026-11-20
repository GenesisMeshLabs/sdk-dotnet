using System.Net;
using System.Net.Sockets;
using System.Text;
using GenesisMesh;
using Xunit;

namespace GenesisMesh.Tests;

/// <summary>
/// The client's own HTTP handler does not follow redirects: a signed request stays with the NA it was built for.
/// These tests use real loopback sockets, since the handler under test is the one the client creates.
/// </summary>
public class RedirectTests
{
    private const string Seed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// <summary>A loopback server that answers every request with one fixed response and records the requests.</summary>
    private sealed class Loopback : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Func<string> _answer;
        public readonly List<string> Requests = [];
        public string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public Loopback(Func<string> answer)
        {
            _answer = answer;
            _listener.Start();
            _ = Task.Run(Serve);
        }

        private async Task Serve()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    var stream = client.GetStream();
                    var request = await ReadRequest(stream, _stop.Token);
                    lock (Requests) Requests.Add(request);
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(_answer()), _stop.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        /// <summary>Headers and, by Content-Length, the body.</summary>
        private static async Task<string> ReadRequest(NetworkStream stream, CancellationToken ct)
        {
            var buffer = new byte[65536];
            var read = 0;
            while (true)
            {
                var n = await stream.ReadAsync(buffer.AsMemory(read), ct);
                if (n == 0) break;
                read += n;
                var text = Encoding.ASCII.GetString(buffer, 0, read);
                var end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (end < 0) continue;
                var length = 0;
                foreach (var line in text[..end].Split("\r\n"))
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        length = int.Parse(line["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
                if (read >= end + 4 + length) return text;
            }
            return Encoding.ASCII.GetString(buffer, 0, read);
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            _stop.Dispose();
        }
    }

    private static string Ok(string body) =>
        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";

    private static string WithBody(int status, string body) =>
        $"HTTP/1.1 {status} Answer\r\n" + (status == 302 ? "Location: /elsewhere\r\n" : "")
        + $"Content-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";

    private static string Redirect(int status, string location) =>
        $"HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task ASignedAdminRequest_IsNotSentOnToTheOriginARedirectNames(int status)
    {
        using var other = new Loopback(() => Ok("""{"attestation_id":"from-the-other-origin"}"""));
        using var na = new Loopback(() => Redirect(status, other.Url + "/admin/attestations"));
        using var gm = new GenesisMeshClient(new ClientOptions { BaseUrl = na.Url, SigningKey = Seed, KeyId = "ops", Audience = "TEST" });

        var post = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.Attestation.Issue(
            new Dictionary<string, object?> { ["subject_id"] = "x", ["roles"] = new[] { "role:client" }, ["validity_hours"] = 1 }));
        Assert.Equal((status, "unexpected_redirect"), (post.Status, post.Code));
        Assert.Contains($"redirect to {other.Url}/admin/attestations; redirects are not followed", post.Message, StringComparison.Ordinal);
        var get = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.EvidenceStore.Status());
        Assert.Equal((status, "unexpected_redirect"), (get.Status, get.Code));

        Assert.Equal(2, na.Requests.Count);
        Assert.All(na.Requests, r => Assert.Contains("X-Admin-Signature:", r, StringComparison.OrdinalIgnoreCase));
        // The other origin never saw the signed requests.
        Assert.Empty(other.Requests);
    }

    [Fact]
    public async Task APublicRequest_IsNotRedirectedEither_AndItsAnswerIsNotTakenFromElsewhere()
    {
        using var other = new Loopback(() => Ok("""{"status":"ok"}"""));
        using var na = new Loopback(() => Redirect(302, other.Url + "/healthz"));
        using var gm = new GenesisMeshClient(new ClientOptions { BaseUrl = na.Url });
        var refused = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.Health.Liveness());
        Assert.Equal((302, "unexpected_redirect"), (refused.Status, refused.Code));
        Assert.Empty(other.Requests);
    }

    [Fact]
    public async Task TheReadOfTheNaKey_IsNotRedirected_AndARedirectIsNotRetried()
    {
        using var other = new Loopback(() => Ok("""{"network_authority":{"public_key":"ATTACKER"}}"""));
        using var na = new Loopback(() => Redirect(307, other.Url + "/sovereign.json"));
        using var gm = new GenesisMeshClient(new ClientOptions
        {
            BaseUrl = na.Url,
            SigningKey = Seed,
            KeyId = "ops",
            Retry = new RetrySettings { Attempts = 3, BaseDelay = TimeSpan.FromMilliseconds(1) },
        });
        var refused = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.EvidenceStore.Status());
        Assert.Equal((307, "unexpected_redirect"), (refused.Status, refused.Code));
        Assert.Single(na.Requests);
        Assert.Empty(other.Requests);
    }

    [Fact]
    public async Task ARedirectWhoseBodyNamesAnError_IsStillARedirect_AndA300IsNot()
    {
        const string body = """{"error":{"code":"invalid_evidence","message":"x"}}""";
        using var na = new Loopback(() =>
            WithBody(302, body));
        using var gm = new GenesisMeshClient(new ClientOptions { BaseUrl = na.Url });
        var refused = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.Health.Liveness());
        Assert.Equal((302, "unexpected_redirect"), (refused.Status, refused.Code));

        using var multiple = new Loopback(() =>
            WithBody(300, body));
        using var other = new GenesisMeshClient(new ClientOptions { BaseUrl = multiple.Url });
        var notARedirect = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => other.Health.Liveness());
        Assert.Equal((300, "invalid_evidence"), (notARedirect.Status, notARedirect.Code));
    }

    [Fact]
    public async Task AnEndpointThatRedirects_IsReportedReachableAndNotReady()
    {
        using var other = new Loopback(() => Ok("""{"status":"ready"}"""));
        using var na = new Loopback(() => Redirect(302, other.Url + "/readyz"));
        using var gm = new GenesisMeshClient(new ClientOptions { BaseUrl = na.Url });
        var endpoint = Assert.Single(await gm.Health.Endpoints());
        Assert.Equal((true, false), (endpoint.Reachable, endpoint.Ready));
        Assert.Contains("redirect", endpoint.Error, StringComparison.Ordinal);
        Assert.Empty(other.Requests);
    }

    [Fact]
    public async Task AHandlerOfTheCallers_KeepsItsOwnSetting()
    {
        // Documented on ClientOptions.HttpHandler: the caller's handler decides; with AllowAutoRedirect false it does not follow.
        using var other = new Loopback(() => Ok("""{"status":"ok"}"""));
        using var na = new Loopback(() => Redirect(302, other.Url + "/healthz"));
        using var careful = new SocketsHttpHandler { AllowAutoRedirect = false };
        using var gm = new GenesisMeshClient(new ClientOptions { BaseUrl = na.Url, HttpHandler = careful });
        var refused = await Assert.ThrowsAnyAsync<GenesisMeshException>(() => gm.Health.Liveness());
        Assert.Equal("unexpected_redirect", refused.Code);
        Assert.Empty(other.Requests);
    }
}

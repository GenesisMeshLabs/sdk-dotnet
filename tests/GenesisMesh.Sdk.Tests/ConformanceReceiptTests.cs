using System.Text.Json;
using GenesisMesh.Tests;
using Xunit;

namespace GenesisMesh.Sdk.Tests;

/// <summary>
/// The conformance receipts against the suite files, read independently of the runners: every suite copied here
/// has one receipt, every vector of every kind is counted once (run or not run), and the kinds this SDK must run
/// are run in full.
/// </summary>
public class ConformanceReceiptTests
{
    /// <summary>
    /// The kinds this SDK must run, per suite: those of the <c>governed</c> tier the core's
    /// <c>contract/bundle.json</c> assigns sdk-dotnet, and those of the <c>verifier</c> tier, which it also
    /// meets. Null for every kind except the suite's <c>na_only_kinds</c>.
    /// </summary>
    private static readonly Dictionary<string, string[]?> Required = new()
    {
        ["admin_auth"] = null,
        ["canonical"] = null,
        ["consensus"] = null,
        ["interop"] = null,
        ["field_registry"] = ["unknown_fields", "verify_decision", "verify_agreement", "entry_kind", "export"],
        ["audit"] = null,
        ["grants"] = null,
        // time_bounds and policy_history are NA-only in the bundle; this copy of the suite does not say so.
        ["out_of_band"] = ["canonical_form", "metadata_problem", "verify_export", "verify_record"],
        ["remediation"] = null,
        ["vouching"] = null,
    };

    private static ConformanceReceipt[] Receipts() =>
    [
        AdminAuthTests.Receipt(),
        CanonicalSuiteTests.Receipt(),
        ConsensusTests.Receipt(),
        FieldRegistryConformanceTests.Receipt(),
        ConformanceTests.Receipt(),
        KeyHistoryTests.Receipt(),
        GrantsTests.Receipt(),
        OutOfBandTests.Receipt(),
        RemediationTests.Receipt(),
        VouchingTests.Receipt(),
    ];

    private static int Get(JsonElement counts, string kind) =>
        counts.TryGetProperty(kind, out var n) ? n.GetInt32() : 0;

    [Fact]
    public void EverySuiteHasOneReceiptThatAccountsForEveryVector()
    {
        var dir = Directory.CreateTempSubdirectory("gm-receipts-");
        try
        {
            // Twice, as the two target frameworks write them: the second replaces the first.
            foreach (var receipt in Receipts().Concat(Receipts())) ConformanceReceipts.WriteTo(dir.FullName, receipt);

            var suites = Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "testdata", "conformance"), "*.json")
                .Select(Path.GetFileNameWithoutExtension).Order(StringComparer.Ordinal).ToList();
            Assert.Equal(Required.Keys.Order(StringComparer.Ordinal), suites);
            var files = Directory.GetFiles(dir.FullName);
            Assert.Equal(suites.Count, files.Length);

            foreach (var file in files)
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                var r = doc.RootElement;
                var suite = r.GetProperty("suite").GetString()!;
                Assert.Equal("gm.contract.receipt/1", r.GetProperty("schema").GetString());
                Assert.StartsWith(suite + ".", Path.GetFileName(file), StringComparison.Ordinal);
                Assert.Equal($"tests/GenesisMesh.Sdk.Tests/testdata/conformance/{suite}.json", r.GetProperty("file").GetString());
                Assert.Matches(@"^tests/GenesisMesh\.Sdk\.Tests/\w+\.cs:\w+$", r.GetProperty("runner").GetString());

                using var suiteDoc = JsonDocument.Parse(File.ReadAllText(ConformanceReceipts.SuitePath(suite)));
                var inFile = suiteDoc.RootElement.GetProperty("vectors").EnumerateArray()
                    .GroupBy(ConformanceReceipts.KindOf).ToDictionary(g => g.Key, g => g.Count());
                var run = r.GetProperty("run");
                var notRun = r.GetProperty("not_run");
                var named = run.EnumerateObject().Concat(notRun.EnumerateObject()).ToList();
                Assert.All(named, p => Assert.True(p.Value.GetInt32() > 0 && inFile.ContainsKey(p.Name), $"{suite}: {p.Name}"));
                foreach (var (kind, count) in inFile)
                    Assert.True(Get(run, kind) + Get(notRun, kind) == count, $"{suite}: {kind} is not accounted for");

                var naOnly = suiteDoc.RootElement.TryGetProperty("na_only_kinds", out var na)
                    ? na.EnumerateArray().Select(k => k.GetString()!).ToHashSet() : [];
                var required = Required[suite] ?? inFile.Keys.Where(k => !naOnly.Contains(k)).ToArray();
                foreach (var kind in required)
                    Assert.True(Get(run, kind) == inFile.GetValueOrDefault(kind, -1), $"{suite}: required kind {kind} is not run in full");
            }
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    /// <summary>
    /// A receipt counts only the rows that passed: one admin_auth vector checked is one run, the rest are in
    /// neither count, so the core's receipt-check finds them missing.
    /// </summary>
    [Fact]
    public void AReceiptCountsOnlyTheVectorsThatPassed()
    {
        var declared = AdminAuthTests.Receipt();
        Assert.True(declared.Run[ConformanceReceipts.NoKind] > 1);

        var one = ConformanceReceipts.Checked(declared, ["adm-001"]);
        Assert.Equal(1, Assert.Single(one.Run).Value);
        Assert.Equal(declared.NotRun, one.NotRun);
        Assert.Empty(ConformanceReceipts.Checked(declared, []).Run);
        Assert.Equal(declared.Run, ConformanceReceipts.Checked(declared, AdminAuthTests.VectorIds()
            .Select(row => (string)row[0]).ToList()).Run);
    }

    [Fact]
    public void AVectorTheRunnerDoesNotRunCannotPass()
    {
        Assert.Throws<InvalidOperationException>(() => ConformanceReceipts.Checked(AdminAuthTests.Receipt(), ["no-such-vector"]));
        var grants = GrantsTests.Receipt();
        using var doc = JsonDocument.Parse(File.ReadAllText(ConformanceReceipts.SuitePath("grants")));
        var notRun = doc.RootElement.GetProperty("vectors").EnumerateArray()
            .First(v => grants.NotRun.ContainsKey(ConformanceReceipts.KindOf(v))).GetProperty("id").GetString()!;
        Assert.Throws<InvalidOperationException>(() => ConformanceReceipts.Checked(grants, [notRun]));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NothingIsWrittenWithoutADirectory(string? directory) =>
        Assert.Null(ConformanceReceipts.WriteTo(directory, AdminAuthTests.Receipt()));
}

using System.Collections.Frozen;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GenesisMesh;

// The response types below carry the Network Authority's own JSON field names.
// Before 1.0.2 several declared names the NA never sends, so those properties
// were always empty (and verify results always reported Valid == false). The
// old names are kept as obsolete properties, filled in when a response is
// deserialized, and never serialized: serializing a deserialized record gives
// the NA's fields.

// ── Agreements ────────────────────────────────────────────────────────────────

/// <summary>Request body for POST /admin/agreements/offer.</summary>
public sealed class CapabilityOffer
{
    /// <summary>Not read by the NA: the offer is always made by the NA's own sovereign.</summary>
    [JsonPropertyName("offeror_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OfferorSovereignId { get; set; }

    /// <summary>The sovereign the offer is made to. Required.</summary>
    [JsonPropertyName("responder_sovereign_id")]
    public string ResponderSovereignId { get; set; } = "";

    /// <summary>The capabilities requested. Required, at least one.</summary>
    [JsonPropertyName("capabilities")]
    public IList<string> Capabilities { get; set; } = [];

    /// <summary>Not read by the NA: an offer requests capabilities, not roles.</summary>
    [JsonPropertyName("roles")]
    public IList<string> Roles { get; set; } = [];

    /// <summary>Start of the requested terms (ISO 8601). Required, before <see cref="ValidUntil"/>.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>End of the requested terms (ISO 8601). Required.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>When the offer lapses unless it is accepted (ISO 8601). Required.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";

    /// <summary>Not read by the NA.</summary>
    [JsonPropertyName("metadata")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, string>? Metadata { get; set; }
}

/// <summary>
/// Returned by POST /admin/agreements/offer (a CapabilityOffer) and by
/// POST /admin/agreements/counter (a CapabilityCounter). Pass an offer to
/// Agreement.Accept. A counter carries AgreedTerms and ResponderEvidence where
/// an offer carries RequestedTerms and CreatedAt.
/// </summary>
public sealed class OfferRecord
{
    /// <summary>Unique offer identifier; a counter carries the ID of the offer it answers.</summary>
    [JsonPropertyName("offer_id")]
    public string OfferId { get; set; } = "";

    /// <summary>The sovereign that made the offer.</summary>
    [JsonPropertyName("offerer_sovereign_id")]
    public string OffererSovereignId { get; set; } = "";

    /// <summary>The sovereign the offer is made to.</summary>
    [JsonPropertyName("responder_sovereign_id")]
    public string ResponderSovereignId { get; set; } = "";

    /// <summary>Offer only: the capabilities, scope and validity window requested.</summary>
    [JsonPropertyName("requested_terms")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement RequestedTerms { get; set; }

    /// <summary>Counter only: the terms the responder proposes, a subset of the requested terms.</summary>
    [JsonPropertyName("agreed_terms")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement AgreedTerms { get; set; }

    /// <summary>Trust evidence from the offerer toward the responder.</summary>
    [JsonPropertyName("offerer_evidence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement OffererEvidence { get; set; }

    /// <summary>Counter only: trust evidence from the responder toward the offerer.</summary>
    [JsonPropertyName("responder_evidence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ResponderEvidence { get; set; }

    /// <summary>Signatures over the canonical body: the offerer's on an offer, the responder's on a counter.</summary>
    [JsonPropertyName("signatures")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signatures { get; set; }

    /// <summary>SHA-256 hex of the offerer's recognition graph when the offer was made.</summary>
    [JsonPropertyName("graph_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GraphDigest { get; set; }

    /// <summary>Offer only: when the offer was made.</summary>
    [JsonPropertyName("created_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CreatedAt { get; set; }

    /// <summary>When the offer lapses; a counter inherits the offer's.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";
}

/// <summary>Returned by POST /admin/agreements/accept: the agreement with both parties' signatures.</summary>
public sealed class AgreementRecord : IJsonOnDeserialized
{
    /// <summary>Unique agreement identifier.</summary>
    [JsonPropertyName("agreement_id")]
    public string AgreementId { get; set; } = "";

    /// <summary>The offer the agreement started from.</summary>
    [JsonPropertyName("offer_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OfferId { get; set; }

    /// <summary>The sovereign that made the offer.</summary>
    [JsonPropertyName("offerer_sovereign_id")]
    public string OffererSovereignId { get; set; } = "";

    /// <summary>The sovereign that accepted it.</summary>
    [JsonPropertyName("responder_sovereign_id")]
    public string ResponderSovereignId { get; set; } = "";

    /// <summary>The capabilities, scope and validity window both parties signed.</summary>
    [JsonPropertyName("agreed_terms")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement AgreedTerms { get; set; }

    /// <summary>Trust evidence from the offerer toward the responder.</summary>
    [JsonPropertyName("offerer_evidence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement OffererEvidence { get; set; }

    /// <summary>Trust evidence from the responder toward the offerer.</summary>
    [JsonPropertyName("responder_evidence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ResponderEvidence { get; set; }

    /// <summary>SHA-256 hex of the offerer's recognition graph at agreement time.</summary>
    [JsonPropertyName("graph_digest")]
    public string GraphDigest { get; set; } = "";

    /// <summary>When the agreement was established.</summary>
    [JsonPropertyName("established_at")]
    public string EstablishedAt { get; set; } = "";

    /// <summary>When the agreement ends.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";

    /// <summary>Both parties' signatures over the canonical agreement body.</summary>
    [JsonPropertyName("signatures")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signatures { get; set; }

    /// <summary>The capabilities in AgreedTerms, filled in on deserialization.</summary>
    [JsonIgnore, Obsolete("Read agreed_terms (AgreedTerms); this is filled from it.")]
    public IList<string> Capabilities { get; set; } = [];

    /// <summary>Obsolete: agreements carry no roles; always empty.</summary>
    [JsonIgnore, Obsolete("Agreements carry no roles; always empty.")]
    public IList<string> Roles { get; set; } = [];

    /// <summary>Obsolete: the NA sends no agreement status; always empty.</summary>
    [JsonIgnore, Obsolete("The NA sends no agreement status; always empty.")]
    public string Status { get; set; } = "";

    /// <summary>Obsolete: the same as <see cref="EstablishedAt"/>.</summary>
    [JsonIgnore, Obsolete("Use EstablishedAt, which this is filled from.")]
    public string CreatedAt { get; set; } = "";

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        if (AgreedTerms.ValueKind == JsonValueKind.Object
            && AgreedTerms.TryGetProperty("capabilities", out var caps)
            && caps.ValueKind == JsonValueKind.Array)
        {
            Capabilities = caps.EnumerateArray().Select(c => c.GetString() ?? "").ToList();
        }
        CreatedAt = EstablishedAt;
#pragma warning restore CS0618
    }
}

// ── Boundary ──────────────────────────────────────────────────────────────────

/// <summary>
/// Returned by POST /admin/boundary/decide: the decision the NA signed.
/// Authorized is the answer; DenialReason says why when it is false.
/// </summary>
public sealed class BoundaryDecision : IJsonOnDeserialized
{
    /// <summary>Unique decision identifier.</summary>
    [JsonPropertyName("decision_id")]
    public string DecisionId { get; set; } = "";

    /// <summary>The context record (the request) the decision was made for.</summary>
    [JsonPropertyName("context_id")]
    public string ContextId { get; set; } = "";

    /// <summary>The agreement or delegated agreement the request ran under, if any.</summary>
    [JsonPropertyName("agreement_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AgreementId { get; set; }

    /// <summary>True when every gate passed.</summary>
    [JsonPropertyName("authorized")]
    public bool Authorized { get; set; }

    /// <summary>Why the request was denied; null when it is authorized.</summary>
    // Written even when null (1.9.0): the NA signs the field as null, and a decision passed back without it fails its
    // signature.
    [JsonPropertyName("denial_reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? DenialReason { get; set; }

    /// <summary>Each gate's result, in evaluation order.</summary>
    [JsonPropertyName("gate_results")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement GateResults { get; set; }

    /// <summary>When the decision was made.</summary>
    [JsonPropertyName("decision_made_at")]
    public string DecisionMadeAt { get; set; } = "";

    /// <summary>When this authorization ends: a decision is not a lasting grant.</summary>
    [JsonPropertyName("decision_valid_until")]
    public string DecisionValidUntil { get; set; } = "";

    /// <summary>The operator whose key signed the decision.</summary>
    [JsonPropertyName("operator_sovereign_id")]
    public string OperatorSovereignId { get; set; } = "";

    /// <summary>Proof of a fresh evaluation, when the NA requires one; signed with the decision.</summary>
    [JsonPropertyName("freshness_proof")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement FreshnessProof { get; set; }

    /// <summary>The boundary policy the decision was made under (v0.58); signed when present.</summary>
    [JsonPropertyName("policy_binding")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement PolicyBinding { get; set; }

    /// <summary>The membership attestation the decision was made on (v0.58.1); signed when present.</summary>
    [JsonPropertyName("attestation_binding")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement AttestationBinding { get; set; }

    /// <summary>The operator's Ed25519 signature over the canonical decision.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }

    /// <summary>Obsolete: the same as <see cref="Authorized"/>.</summary>
    [JsonIgnore, Obsolete("Use Authorized, which this is filled from.")]
    public bool Allowed { get; set; }

    /// <summary>Obsolete: the same as <see cref="DenialReason"/>.</summary>
    [JsonIgnore, Obsolete("Use DenialReason, which this is filled from (null when authorized).")]
    public string? Reason { get; set; }

    /// <summary>Obsolete: the same as <see cref="DecisionMadeAt"/>.</summary>
    [JsonIgnore, Obsolete("Use DecisionMadeAt, which this is filled from.")]
    public string IssuedAt { get; set; } = "";

    /// <summary>Obsolete: not part of a decision; always null.</summary>
    [JsonIgnore, Obsolete("Not part of a decision (it is in the ContextRecord); always null.")]
    public string? RequestingAgentId { get; set; }

    /// <summary>Obsolete: not part of a decision; always null.</summary>
    [JsonIgnore, Obsolete("Not part of a decision; always null.")]
    public string? TargetAgentId { get; set; }

    /// <summary>Obsolete: not part of a decision; always null.</summary>
    [JsonIgnore, Obsolete("Not part of a decision; always null.")]
    public string? Capability { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        Allowed = Authorized;
        Reason = DenialReason;
        IssuedAt = DecisionMadeAt;
#pragma warning restore CS0618
    }
}

// ── Evidence ──────────────────────────────────────────────────────────────────

/// <summary>
/// Passed to Evidence.Build — wrapped in {"decision": ...} before posting. The
/// NA signs what it is given: set Trusted, HopCount and the other fields from
/// the decision being recorded.
/// </summary>
public sealed class TrustDecision
{
    /// <summary>The sovereign that evaluated trust. Required by the NA.</summary>
    [JsonPropertyName("source_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SourceSovereignId { get; set; }

    /// <summary>The sovereign whose recognition was evaluated. Required by the NA.</summary>
    [JsonPropertyName("target_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TargetSovereignId { get; set; }

    /// <summary>allow, warn, block or escalate; the NA refuses any other value (400 invalid_verdict).</summary>
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = "";

    /// <summary>Machine-readable reason code for the verdict.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>The roles checked against the treaty scope.</summary>
    [JsonPropertyName("requested_roles")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? RequestedRoles { get; set; }

    /// <summary>Whether an active recognition path was found.</summary>
    [JsonPropertyName("trusted")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Trusted { get; set; }

    /// <summary>The recognition path found, hop by hop.</summary>
    [JsonPropertyName("trust_path")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<IDictionary<string, object?>>? TrustPath { get; set; }

    /// <summary>The number of treaty hops on the path.</summary>
    [JsonPropertyName("hop_count")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public int HopCount { get; set; }

    /// <summary>The signals behind the verdict, each <c>{code, severity, detail}</c>.</summary>
    [JsonPropertyName("signals")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<object>? Signals { get; set; }

    /// <summary>When trust was evaluated (ISO 8601).</summary>
    [JsonPropertyName("evaluated_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EvaluatedAt { get; set; }

    /// <summary>Not read by the NA.</summary>
    [JsonPropertyName("subject_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SubjectId { get; set; }

    /// <summary>Not read by the NA.</summary>
    [JsonPropertyName("context")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, object>? Context { get; set; }
}

/// <summary>Returned by POST /admin/trust-evidence.</summary>
public sealed class TrustEvidence : IJsonOnDeserialized
{
    /// <summary>Unique evidence identifier.</summary>
    [JsonPropertyName("evidence_id")]
    public string EvidenceId { get; set; } = "";

    /// <summary>The sovereign that issued and signed the evidence.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The sovereign that evaluated trust, usually the issuer.</summary>
    [JsonPropertyName("source_sovereign_id")]
    public string SourceSovereignId { get; set; } = "";

    /// <summary>The sovereign whose recognition was evaluated.</summary>
    [JsonPropertyName("target_sovereign_id")]
    public string TargetSovereignId { get; set; } = "";

    /// <summary>allow, warn, block or escalate.</summary>
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = "";

    /// <summary>Machine-readable reason code for the verdict.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>Whether an active recognition path was found.</summary>
    [JsonPropertyName("trusted")]
    public bool Trusted { get; set; }

    /// <summary>The number of treaty hops on the path.</summary>
    [JsonPropertyName("hop_count")]
    public int HopCount { get; set; }

    /// <summary>The roles checked against the treaty scope.</summary>
    [JsonPropertyName("requested_roles")]
    public IList<string> RequestedRoles { get; set; } = [];

    /// <summary>The signals behind the verdict, each <c>{code, severity, detail}</c>.</summary>
    [JsonPropertyName("signals")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signals { get; set; }

    /// <summary>SHA-256 hex of the recognition graph the evaluation used.</summary>
    [JsonPropertyName("graph_digest")]
    public string GraphDigest { get; set; } = "";

    /// <summary>When trust was evaluated.</summary>
    [JsonPropertyName("evaluated_at")]
    public string EvaluatedAt { get; set; } = "";

    /// <summary>When the evidence was issued.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>The issuer's signing key ID.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>Operator metadata, if any.</summary>
    [JsonPropertyName("metadata")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Metadata { get; set; }

    /// <summary>The issuer's signatures over the canonical evidence.</summary>
    [JsonPropertyName("signatures")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signatures { get; set; }

    /// <summary>Obsolete: the same as <see cref="IssuerSovereignId"/>.</summary>
    [JsonIgnore, Obsolete("Use IssuerSovereignId, which this is filled from.")]
    public string? IssuerId { get; set; }

    /// <summary>Obsolete: the same as <see cref="TargetSovereignId"/>.</summary>
    [JsonIgnore, Obsolete("Use TargetSovereignId, which this is filled from.")]
    public string? SubjectId { get; set; }

    /// <summary>Obsolete: the first entry of <see cref="Signatures"/>.</summary>
    [JsonIgnore, Obsolete("Use Signatures; this is filled from its first entry.")]
    public JsonElement Signature { get; set; }

    /// <summary>Obsolete: trust evidence names no decision; always null.</summary>
    [JsonIgnore, Obsolete("Trust evidence names no decision; always null.")]
    public string? DecisionId { get; set; }

    /// <summary>Obsolete: trust evidence does not embed the decision; always undefined.</summary>
    [JsonIgnore, Obsolete("Trust evidence does not embed the decision; always undefined.")]
    public JsonElement Decision { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        IssuerId = IssuerSovereignId;
        SubjectId = TargetSovereignId;
        Signature = ModelHelpers.FirstSignature(Signatures);
#pragma warning restore CS0618
    }
}

// ── Attestation ───────────────────────────────────────────────────────────────

/// <summary>Returned by POST /admin/attestations.</summary>
public sealed class MembershipAttestation : IJsonOnDeserialized
{
    /// <summary>Unique attestation identifier.</summary>
    [JsonPropertyName("attestation_id")]
    public string AttestationId { get; set; } = "";

    /// <summary>The sovereign that issued the attestation.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The member: a person, agent or service.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>The member's public key, when the attestation binds one.</summary>
    // Written even when null (1.9.0): the NA signs the field as null, and a record passed back without it fails its
    // signature.
    [JsonPropertyName("subject_public_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? SubjectPublicKey { get; set; }

    /// <summary>The roles the issuer grants the member.</summary>
    [JsonPropertyName("roles")]
    public IList<string> Roles { get; set; } = [];

    /// <summary>The membership status on the issuer's side.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>When the attestation was issued.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>Start of the attestation's validity.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>When the attestation expires.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";

    /// <summary>The issuer's signing key ID.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>Scoped claims. Attestation-based boundary decisions read <c>capabilities</c> and <c>apps</c>.</summary>
    [JsonPropertyName("claims")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Claims { get; set; }

    /// <summary>The issuer's signatures over the canonical attestation.</summary>
    [JsonPropertyName("signatures")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signatures { get; set; }

    /// <summary>Obsolete: the same as <see cref="SubjectId"/>.</summary>
    [JsonIgnore, Obsolete("Use SubjectId, which this is filled from.")]
    public string? SubjectSovereignId { get; set; }

    /// <summary>Obsolete: the first entry of <see cref="Signatures"/>.</summary>
    [JsonIgnore, Obsolete("Use Signatures; this is filled from its first entry.")]
    public JsonElement Signature { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        SubjectSovereignId = SubjectId;
        Signature = ModelHelpers.FirstSignature(Signatures);
#pragma warning restore CS0618
    }
}

// ── Attestation reads (1.9.0) ─────────────────────────────────────────────────

/// <summary>
/// A stored attestation with its current status (GET /attestations/&lt;id&gt;, and each entry of an operator's list).
/// The signed body keeps the status it was issued with: <see cref="Status"/> is what holds now.
/// </summary>
public sealed class AttestationRecord
{
    /// <summary>
    /// The attestation as the NA signed it. Null in an unsigned read from an NA 1.10.0, which gives the status and
    /// lineage only.
    /// </summary>
    [JsonPropertyName("attestation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public MembershipAttestation? Attestation { get; set; }

    /// <summary>1.10.0: the attestation's ID in an unsigned read, which has no <see cref="Attestation"/>; null otherwise.</summary>
    [JsonPropertyName("attestation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AttestationId { get; set; }

    /// <summary><c>active</c>, <c>suspended</c> or <c>revoked</c>, now.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>When it was revoked; null while it is not.</summary>
    [JsonPropertyName("revoked_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? RevokedAt { get; set; }

    /// <summary>Why it was revoked; null while it is not.</summary>
    [JsonPropertyName("revocation_reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? RevocationReason { get; set; }

    /// <summary>v1.8.0: the copy this one re-issues under the NA's current key; null for an original.</summary>
    [JsonPropertyName("reissued_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ReissuedFrom { get; set; }

    /// <summary>v1.8.0: the copy that re-issued this one under the NA's current key; null while none has.</summary>
    [JsonPropertyName("superseded_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? SupersededBy { get; set; }
}

/// <summary>
/// An attestation's status and lineage, without the attestation (1.10.0): what an NA 1.10.0 answers to an unsigned
/// GET /attestations/&lt;id&gt; (<see cref="AttestationClient.GetStatus"/>).
/// </summary>
public sealed class AttestationStatusRecord
{
    /// <summary>The attestation's ID; empty from an NA before 1.10.0, which names it inside the attestation.</summary>
    [JsonPropertyName("attestation_id")]
    public string AttestationId { get; set; } = "";

    /// <summary><c>active</c>, <c>suspended</c> or <c>revoked</c>, now.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>When it was revoked; null while it is not.</summary>
    [JsonPropertyName("revoked_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? RevokedAt { get; set; }

    /// <summary>Why it was revoked; null while it is not.</summary>
    [JsonPropertyName("revocation_reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? RevocationReason { get; set; }

    /// <summary>The copy this one re-issues under the NA's current key; null for an original.</summary>
    [JsonPropertyName("reissued_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ReissuedFrom { get; set; }

    /// <summary>The copy that re-issued this one under the NA's current key; null while none has.</summary>
    [JsonPropertyName("superseded_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? SupersededBy { get; set; }
}

/// <summary>Returned by GET /attestations (<see cref="AttestationClient.List"/>).</summary>
public sealed class AttestationList
{
    /// <summary>How many attestations match.</summary>
    [JsonPropertyName("count")]
    public int Count { get; set; }

    /// <summary>The attestations, for an operator-signed request; null for an unsigned one, which gets the count only.</summary>
    [JsonPropertyName("attestations")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<AttestationRecord>? Attestations { get; set; }
}

/// <summary>Filters for <see cref="AttestationClient.List"/>; every filter left null matches everything.</summary>
public sealed class ListAttestationsParams
{
    /// <summary>The issuing sovereign. Needs a signing key.</summary>
    public string? IssuerSovereignId { get; init; }
    /// <summary>The member. Needs a signing key.</summary>
    public string? SubjectId { get; init; }
    /// <summary><c>active</c>, <c>suspended</c> or <c>revoked</c>.</summary>
    public string? Status { get; init; }
}

/// <summary>A request to <see cref="AttestationClient.Verify"/>.</summary>
public sealed class VerifyAttestationRequest
{
    /// <summary>The attestation, as its issuer signed it.</summary>
    [JsonPropertyName("attestation")]
    public MembershipAttestation Attestation { get; set; } = new();

    /// <summary>The policy to verify it against; null for the NA's active one.</summary>
    [JsonPropertyName("recognition_policy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RecognitionPolicy? RecognitionPolicy { get; set; }
}

/// <summary>Returned by POST /attestations/verify.</summary>
public sealed class AttestationVerification
{
    /// <summary>True when the policy accepts the attestation.</summary>
    [JsonPropertyName("accepted")]
    public bool Accepted { get; set; }

    /// <summary>
    /// <c>accepted</c>, or why not: <c>missing_signature</c>, <c>invalid_signature</c>, <c>unknown_issuer</c>,
    /// <c>bad_status</c>, <c>outside_validity_window</c>, <c>role_not_allowed</c>, <c>locally_revoked</c>, or (v1.8.0, for
    /// the NA's own attestations) <c>not_held</c> and <c>outlives_key</c>.
    /// </summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>The attestation's issuer, when it could be read.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? IssuerSovereignId { get; set; }

    /// <summary>The attestation's ID, when it could be read.</summary>
    [JsonPropertyName("attestation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? AttestationId { get; set; }
}

/// <summary>A sovereign's policy for accepting other sovereigns' membership attestations (GET /recognition-policy).</summary>
public sealed class RecognitionPolicy
{
    /// <summary>The sovereign applying the policy.</summary>
    [JsonPropertyName("local_sovereign_id")]
    public string LocalSovereignId { get; set; } = "";

    /// <summary>The issuers it accepts.</summary>
    [JsonPropertyName("recognized_issuers")]
    public List<RecognizedIssuer> RecognizedIssuers { get; set; } = [];

    /// <summary>Attestations it refuses whatever their issuer's status, by ID.</summary>
    [JsonPropertyName("revoked_attestation_ids")]
    public List<string> RevokedAttestationIds { get; set; } = [];
}

/// <summary>One issuer a <see cref="RecognitionPolicy"/> accepts.</summary>
public sealed class RecognizedIssuer
{
    /// <summary>The issuing sovereign.</summary>
    [JsonPropertyName("sovereign_id")]
    public string SovereignId { get; set; } = "";

    /// <summary>Its accepted signing keys, base64 Ed25519.</summary>
    [JsonPropertyName("public_keys")]
    public List<string> PublicKeys { get; set; } = [];

    /// <summary>The roles it may attest; empty grants none.</summary>
    [JsonPropertyName("allowed_roles")]
    public List<string> AllowedRoles { get; set; } = [];

    /// <summary>
    /// The attestation statuses accepted from it; by default <c>active</c>, as the NA reads an issuer that names none.
    /// Empty accepts no attestation.
    /// </summary>
    [JsonPropertyName("accepted_statuses")]
    public List<string> AcceptedStatuses { get; set; } = ["active"];
}

/// <summary>
/// A sovereign's signed feed of the attestations it revoked (GET /sovereign-revocation-feed). Serialized as the NA
/// sends it: <see cref="RevokedGrantIds"/> is left out when absent, as the NA signs it.
/// </summary>
public sealed class SovereignRevocationFeed
{
    /// <summary>The feed's ID (a UUID).</summary>
    [JsonPropertyName("feed_id")]
    public string FeedId { get; set; } = "";

    /// <summary>The sovereign whose revocations it lists.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>How many revocations it counts; it never goes back.</summary>
    [JsonPropertyName("sequence")]
    public long Sequence { get; set; }

    /// <summary>When the NA signed it.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>v1.8.0: every revoked copy, superseded ones included.</summary>
    [JsonPropertyName("revoked_attestation_ids")]
    public List<string> RevokedAttestationIds { get; set; } = [];

    /// <summary>Why each was revoked, by ID.</summary>
    [JsonPropertyName("revocation_reasons")]
    public Dictionary<string, string> RevocationReasons { get; set; } = [];

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signatures, a list of <c>{"key_id", "sig"}</c>, over the feed without them.</summary>
    [JsonPropertyName("signatures")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signatures { get; set; }

    /// <summary>
    /// v1.6.0, left out when absent: with grants on, the grants the issuer revoked that are not yet past their end.
    /// </summary>
    [JsonPropertyName("revoked_grant_ids")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? RevokedGrantIds { get; set; }
}

// ── Disclosure ────────────────────────────────────────────────────────────────

/// <summary>Returned by POST /admin/disclosure/commit.</summary>
public sealed class CapabilityCommitment : IJsonOnDeserialized
{
    /// <summary>Unique commitment identifier.</summary>
    [JsonPropertyName("commitment_id")]
    public string CommitmentId { get; set; } = "";

    /// <summary>The agreement whose capabilities are committed.</summary>
    [JsonPropertyName("agreement_id")]
    public string AgreementId { get; set; } = "";

    /// <summary>The sovereign that built and signed the commitment.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>SHA-256 hex Merkle root over the sorted capabilities.</summary>
    [JsonPropertyName("merkle_root")]
    public string MerkleRoot { get; set; } = "";

    /// <summary>How many capabilities are committed: the count, not the members.</summary>
    [JsonPropertyName("capability_count")]
    public int CapabilityCount { get; set; }

    /// <summary>When the commitment was made.</summary>
    [JsonPropertyName("committed_at")]
    public string CommittedAt { get; set; } = "";

    /// <summary>The issuer's signature over the canonical commitment.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }

    /// <summary>Obsolete: the same as <see cref="CommittedAt"/>.</summary>
    [JsonIgnore, Obsolete("Use CommittedAt, which this is filled from.")]
    public string IssuedAt { get; set; } = "";

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        IssuedAt = CommittedAt;
#pragma warning restore CS0618
    }
}

/// <summary>Returned by POST /disclosure/prove.</summary>
public sealed class CapabilityMembershipProof : IJsonOnDeserialized
{
    /// <summary>Unique proof identifier.</summary>
    [JsonPropertyName("proof_id")]
    public string ProofId { get; set; } = "";

    /// <summary>The commitment the proof is made against.</summary>
    [JsonPropertyName("commitment_id")]
    public string CommitmentId { get; set; } = "";

    /// <summary>The sovereign presenting the proof.</summary>
    [JsonPropertyName("prover_sovereign_id")]
    public string ProverSovereignId { get; set; } = "";

    /// <summary>The one capability proved to be in the committed set.</summary>
    [JsonPropertyName("revealed_capability")]
    public string RevealedCapability { get; set; } = "";

    /// <summary>SHA-256 hex of the revealed capability.</summary>
    [JsonPropertyName("leaf_hash")]
    public string LeafHash { get; set; } = "";

    /// <summary>The sibling hashes from the leaf to the root.</summary>
    [JsonPropertyName("merkle_path")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement MerklePath { get; set; }

    /// <summary>When the proof was made.</summary>
    [JsonPropertyName("proved_at")]
    public string ProvedAt { get; set; } = "";

    /// <summary>Obsolete: the same as <see cref="RevealedCapability"/>.</summary>
    [JsonIgnore, Obsolete("Use RevealedCapability, which this is filled from.")]
    public string Capability { get; set; } = "";

    /// <summary>Obsolete: the same as <see cref="MerklePath"/>.</summary>
    [JsonIgnore, Obsolete("Use MerklePath, which this is filled from.")]
    public JsonElement Proof { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        Capability = RevealedCapability;
        Proof = MerklePath;
#pragma warning restore CS0618
    }
}

// ── Consensus ─────────────────────────────────────────────────────────────────

/// <summary>
/// A validator's signed vote on a JustificationProof (Python <c>ValidatorVote</c>), returned by
/// POST /admin/consensus/vote. Pass it back unchanged when assembling a proof: every field is signed.
/// </summary>
public sealed class ConsensusVote
{
    /// <summary>Unique vote identifier.</summary>
    [JsonPropertyName("vote_id")]
    public string VoteId { get; set; } = "";

    /// <summary>The justification proof voted on.</summary>
    [JsonPropertyName("proof_id")]
    public string ProofId { get; set; } = "";

    /// <summary>The boundary decision the proof is about.</summary>
    [JsonPropertyName("decision_id")]
    public string DecisionId { get; set; } = "";

    /// <summary>The validator that voted.</summary>
    [JsonPropertyName("validator_sovereign_id")]
    public string ValidatorSovereignId { get; set; } = "";

    /// <summary>True approves, false rejects.</summary>
    [JsonPropertyName("vote")]
    public bool Vote { get; set; }

    /// <summary>The validator's reason, if it gave one.</summary>
    // Written even when null (1.9.0): the NA signs the field as null, and a record passed back without it fails its
    // signature.
    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? Reason { get; set; }

    /// <summary>When the vote was cast.</summary>
    [JsonPropertyName("voted_at")]
    public string VotedAt { get; set; } = "";

    /// <summary>Binds the vote to the validator's view of the proof (v0.38); required on approve votes.</summary>
    // Written even when null (1.9.0): the NA signs the field as null, and a record passed back without it fails its
    // signature.
    [JsonPropertyName("context_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ContextDigest { get; set; }

    /// <summary>The validator's signature over the canonical vote.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// K-of-N approval over a JustificationProof, signed by the assembler (Python <c>ConsensusProof</c>).
/// Returned by POST /admin/consensus/proof.
/// </summary>
public sealed class ConsensusProof
{
    /// <summary>Unique consensus identifier.</summary>
    [JsonPropertyName("consensus_id")]
    public string ConsensusId { get; set; } = "";

    /// <summary>The justification proof approved.</summary>
    [JsonPropertyName("proof_id")]
    public string ProofId { get; set; } = "";

    /// <summary>The boundary decision the proof is about.</summary>
    [JsonPropertyName("decision_id")]
    public string DecisionId { get; set; } = "";

    /// <summary>K: distinct named validators that must approve.</summary>
    [JsonPropertyName("required_threshold")]
    public int RequiredThreshold { get; set; }

    /// <summary>N: the named validators.</summary>
    [JsonPropertyName("validator_sovereign_ids")]
    public IList<string> ValidatorSovereignIds { get; set; } = [];

    /// <summary>The validators' signed votes.</summary>
    [JsonPropertyName("votes")]
    public IList<ConsensusVote> Votes { get; set; } = [];

    /// <summary>When the threshold was reached.</summary>
    [JsonPropertyName("reached_at")]
    public string ReachedAt { get; set; } = "";

    /// <summary>When the proof lapses.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";

    /// <summary>Digest of the cascade assessment that cleared the proof; null on proofs before v0.38.</summary>
    // Written even when null (1.9.0): the NA signs the field as null, and a record passed back without it fails its
    // signature.
    [JsonPropertyName("cascade_assessment_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? CascadeAssessmentDigest { get; set; }

    /// <summary>The assembler's signature over the canonical proof.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// Returned by POST /consensus/verify. Reason is one of valid, missing_signature,
/// invalid_assembler_signature, threshold_not_met, invalid_vote_signature, unknown_validator_key,
/// vote_not_in_validator_set, expired, proof_id_mismatch, cascade_detected, missing_context_digest.
/// </summary>
public sealed class ConsensusVerification
{
    /// <summary>True when the proof verified.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; set; }

    /// <summary>valid, or why the proof failed (listed on the class).</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>The verified proof's consensus ID.</summary>
    [JsonPropertyName("consensus_id")]
    public string? ConsensusId { get; set; }
}

// ── Data Usage ────────────────────────────────────────────────────────────────

/// <summary>A data source descriptor inside a DataAccessIntent.</summary>
public sealed class DataSourceDescriptor
{
    /// <summary>The data source's identifier. Required.</summary>
    [JsonPropertyName("source_id")]
    public string SourceId { get; set; } = "";

    /// <summary>personal, proprietary, public or synthetic. Required.</summary>
    [JsonPropertyName("source_type")]
    public string SourceType { get; set; } = "";

    /// <summary>The sovereign that owns the source. Required.</summary>
    [JsonPropertyName("owner_sovereign_id")]
    public string OwnerSovereignId { get; set; } = "";

    /// <summary>The source's classification tags, checked against a policy's prohibited tags.</summary>
    [JsonPropertyName("classification_tags")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? ClassificationTags { get; set; }

    /// <summary>
    /// Not part of the NA's descriptor, which drops it: the volume the NA checks is the intent's <see
    /// cref="DataAccessIntent.EstimatedVolumeBytes"/>.
    /// </summary>
    [JsonPropertyName("estimated_volume_bytes")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? EstimatedVolumeBytes { get; set; }
}

/// <summary>Returned by POST /admin/data-usage/policy and GET /data-usage/policy.</summary>
public sealed class DataLicensePolicy : IJsonOnDeserialized
{
    /// <summary>Unique policy identifier.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The sovereign that grants access to its data.</summary>
    [JsonPropertyName("licensor_sovereign_id")]
    public string LicensorSovereignId { get; set; } = "";

    /// <summary>The sovereign allowed to access it.</summary>
    [JsonPropertyName("licensee_sovereign_id")]
    public string LicenseeSovereignId { get; set; } = "";

    /// <summary>The sources the licensee may access; empty denies every source.</summary>
    [JsonPropertyName("allowed_source_ids")]
    public IList<string> AllowedSourceIds { get; set; } = [];

    /// <summary>read, write, derive or train; empty allows reading only.</summary>
    [JsonPropertyName("allowed_access_types")]
    public IList<string> AllowedAccessTypes { get; set; } = [];

    /// <summary>Classification tags the licensee may not access.</summary>
    [JsonPropertyName("prohibited_classification_tags")]
    public IList<string> ProhibitedClassificationTags { get; set; } = [];

    // Written even when null (1.8.0): the NA signs the field as null, and a record passed
    // back without it fails its signature.
    /// <summary>The most bytes the licensee may access in one session; null for no limit.</summary>
    [JsonPropertyName("max_volume_bytes_per_session")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? MaxVolumeBytesPerSession { get; set; }

    /// <summary>Start of the policy's validity.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>End of the policy's validity.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>The licensor's signature over the canonical policy.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }

    /// <summary>Obsolete: the same as <see cref="LicensorSovereignId"/>.</summary>
    [JsonIgnore, Obsolete("Use LicensorSovereignId, which this is filled from.")]
    public string? LocalSovereignId { get; set; }

    /// <summary>Obsolete: policies name no purposes; always null.</summary>
    [JsonIgnore, Obsolete("Policies name no purposes (see AllowedAccessTypes); always null.")]
    public IList<string>? AllowedPurposes { get; set; }

    /// <summary>Obsolete: the same as <see cref="ValidFrom"/>.</summary>
    [JsonIgnore, Obsolete("Use ValidFrom, which this is filled from.")]
    public string IssuedAt { get; set; } = "";

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        LocalSovereignId = LicensorSovereignId;
        IssuedAt = ValidFrom;
#pragma warning restore CS0618
    }
}

/// <summary>Returned by POST /admin/data-usage/intent.</summary>
public sealed class DataAccessIntent : IJsonOnDeserialized
{
    /// <summary>Unique intent identifier.</summary>
    [JsonPropertyName("intent_id")]
    public string IntentId { get; set; } = "";

    /// <summary>The agent declaring the access.</summary>
    [JsonPropertyName("agent_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AgentSovereignId { get; set; }

    /// <summary>The boundary decision the access runs under.</summary>
    [JsonPropertyName("decision_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DecisionId { get; set; }

    /// <summary>The sources the agent will access.</summary>
    [JsonPropertyName("declared_sources")]
    public IList<DataSourceDescriptor> DeclaredSources { get; set; } = [];

    /// <summary>How it will access them: read, write, derive or train.</summary>
    [JsonPropertyName("declared_access_types")]
    public IList<string> DeclaredAccessTypes { get; set; } = [];

    // Written even when null (1.8.0): the NA signs the field as null, and a record passed
    // back without it fails its signature.
    /// <summary>Estimated bytes to access; null when not estimated.</summary>
    [JsonPropertyName("estimated_volume_bytes")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? EstimatedVolumeBytes { get; set; }

    /// <summary>When the intent was declared.</summary>
    [JsonPropertyName("declared_at")]
    public string DeclaredAt { get; set; } = "";

    /// <summary>When the intent lapses.</summary>
    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = "";

    /// <summary>The signature over the canonical intent.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }

    /// <summary>Obsolete: the same as <see cref="DeclaredSources"/>.</summary>
    [JsonIgnore, Obsolete("Use DeclaredSources, which this is filled from.")]
    public IList<DataSourceDescriptor> Sources { get; set; } = [];

    /// <summary>Obsolete: the same as <see cref="DeclaredAccessTypes"/>.</summary>
    [JsonIgnore, Obsolete("Use DeclaredAccessTypes, which this is filled from.")]
    public IList<string> AccessTypes { get; set; } = [];

    /// <summary>Obsolete: intents name no policy; always null.</summary>
    [JsonIgnore, Obsolete("Intents name no policy; always null.")]
    public string? PolicyId { get; set; }

    /// <summary>Obsolete: intents name no issuer (see <see cref="AgentSovereignId"/>); always null.</summary>
    [JsonIgnore, Obsolete("Intents name no issuer (see AgentSovereignId); always null.")]
    public string? IssuerId { get; set; }

    /// <summary>Obsolete: the same as <see cref="DeclaredAt"/>.</summary>
    [JsonIgnore, Obsolete("Use DeclaredAt, which this is filled from.")]
    public string IssuedAt { get; set; } = "";

    void IJsonOnDeserialized.OnDeserialized()
    {
#pragma warning disable CS0618
        Sources = DeclaredSources;
        AccessTypes = DeclaredAccessTypes;
        IssuedAt = DeclaredAt;
#pragma warning restore CS0618
    }
}

// ── Shared ────────────────────────────────────────────────────────────────────

/// <summary>
/// Returned by the public /verify endpoints. Agreement, boundary and trust-evidence
/// verification answer "accepted"; disclosure and data-usage verification answer
/// "valid". Valid and Accepted are both true when the NA accepted the material,
/// whichever name it used. The other properties are set by the endpoints that send them.
/// </summary>
public sealed class VerifyResult : IJsonOnDeserialized
{
    /// <summary>True when the NA accepted the material; always equal to <see cref="Accepted"/>.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; set; }

    /// <summary>True when the NA accepted the material; always equal to <see cref="Valid"/>.</summary>
    [JsonPropertyName("accepted")]
    public bool Accepted { get; set; }

    /// <summary>Why the material was refused, or the endpoint's reason code when it was accepted.</summary>
    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; set; }

    /// <summary>Boundary verification: whether the verified decision authorizes the action.</summary>
    [JsonPropertyName("authorized")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Authorized { get; set; }

    /// <summary>Agreement verification: the agreement's ID.</summary>
    [JsonPropertyName("agreement_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AgreementId { get; set; }

    /// <summary>Boundary verification: the decision's ID.</summary>
    [JsonPropertyName("decision_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DecisionId { get; set; }

    /// <summary>Trust-evidence verification: the evidence's ID.</summary>
    [JsonPropertyName("evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EvidenceId { get; set; }

    /// <summary>Disclosure verification: the commitment's ID.</summary>
    [JsonPropertyName("commitment_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CommitmentId { get; set; }

    /// <summary>Trust-evidence verification: the sovereign that issued the evidence.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IssuerSovereignId { get; set; }

    /// <summary>Trust-evidence verification: the evidence's verdict.</summary>
    [JsonPropertyName("verdict")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Verdict { get; set; }

    /// <summary>Data-usage verification: the number of violations found.</summary>
    [JsonPropertyName("violation_count")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? ViolationCount { get; set; }

    /// <summary>Data-usage verification: the first violation's reason; Reason is set from it.</summary>
    [JsonPropertyName("violation_reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ViolationReason { get; set; }

    /// <summary>Data-usage verification: each violation found.</summary>
    [JsonPropertyName("violations")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Violations { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        var ok = Valid || Accepted;
        Valid = ok;
        Accepted = ok;
        Reason ??= ViolationReason;
    }
}

// ── Boundary evaluation (v0.58) ───────────────────────────────────────────────

/// <summary>
/// Request body for POST /admin/boundary/evaluate: one basis, an <see cref="AttestationId"/> or an
/// <see cref="Agreement"/>, and the request's context.
/// </summary>
public sealed class EvaluateRequest
{
    /// <summary>The capability requested, such as <c>sp-secret.rotate</c>. Required.</summary>
    [JsonPropertyName("requested_capability")]
    public string RequestedCapability { get; set; } = "";

    /// <summary>The basis: an NA-issued membership attestation (v0.58.1). Set this or <see cref="Agreement"/>.</summary>
    [JsonPropertyName("attestation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AttestationId { get; set; }

    /// <summary>
    /// The basis: a signed agreement as the NA returned it (from JSON, deserialize it with
    /// <see cref="Auth.SerializerOptions"/>). Set this or <see cref="AttestationId"/>.
    /// </summary>
    [JsonPropertyName("agreement")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AgreementRecord? Agreement { get; set; }

    /// <summary>The request's parameters and attributes, which the policy gates read. Never put secret values in it.</summary>
    [JsonPropertyName("context")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EvaluationContext? Context { get; set; }
}

/// <summary>The context of a boundary evaluation (<see cref="EvaluateRequest.Context"/>).</summary>
public sealed class EvaluationContext
{
    /// <summary>The request's parameters, such as <c>app_id</c> or <c>lifetime_days</c>; gates read them as <c>request_parameters.&lt;name&gt;</c>.</summary>
    [JsonPropertyName("request_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, object?>? RequestParameters { get; set; }

    /// <summary>Normalized facts for policy gates, such as <c>owner</c> or <c>environment</c>; gates read them as <c>attributes.&lt;name&gt;</c>.</summary>
    [JsonPropertyName("attributes")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, object?>? Attributes { get; set; }

    /// <summary>Who requests; defaults to the attestation's subject or the agreement's responder.</summary>
    [JsonPropertyName("requester_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RequesterSovereignId { get; set; }

    /// <summary>Who provides the capability.</summary>
    [JsonPropertyName("provider_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProviderSovereignId { get; set; }

    /// <summary>The context record's ID; the NA assigns one when unset.</summary>
    [JsonPropertyName("context_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ContextId { get; set; }

    /// <summary>The context's freshness sequence, for a basis that requires fresh context.</summary>
    [JsonPropertyName("context_freshness_seq")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ContextFreshnessSeq { get; set; }

    /// <summary>An agreement basis only: <c>direct</c> (the default), <c>agreement</c> or <c>delegation</c>.</summary>
    [JsonPropertyName("parent_kind")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ParentKind { get; set; }
}

/// <summary>
/// Returned by POST /admin/boundary/evaluate: the signed decision and its justification proof. A denial is a signed
/// decision with <see cref="BoundaryDecision.Authorized"/> false, not an error.
/// </summary>
public sealed class BoundaryEvaluation
{
    /// <summary>The decision the NA signed, with its policy and attestation bindings.</summary>
    [JsonPropertyName("decision")]
    public BoundaryDecision Decision { get; set; } = new();

    /// <summary>The signed trace of every gate the decision passed or failed, as received.</summary>
    [JsonPropertyName("justification_proof")]
    public JsonElement JustificationProof { get; set; }
}

// ── Boundary policies (v0.58) ─────────────────────────────────────────────────

/// <summary>
/// A boundary policy as declared, for validation and publication (POST /admin/boundary-policies): the NA assigns the
/// version, the issuer and the signature.
/// </summary>
public sealed class BoundaryPolicyIntent
{
    /// <summary>The policy's ID; each publication adds a version of it. Required.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>What the policy is for.</summary>
    [JsonPropertyName("description")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; set; }

    /// <summary>Start of the policy's validity (ISO 8601). Required.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>End of the policy's validity (ISO 8601). Required.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>Which requests the policy applies to; every request when unset.</summary>
    [JsonPropertyName("selector")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PolicySelector? Selector { get; set; }

    /// <summary>The gates a request must pass, in order.</summary>
    [JsonPropertyName("gates")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<GateSpec>? Gates { get; set; }

    /// <summary>Per gate ID (or <c>*</c> for every other gate), what a DENY by that gate leads to (1.4.0).</summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, GateRemediation>? Remediation { get; set; }

    /// <summary>
    /// True when every change allowed under the policy is reviewed by a second holder (1.4.0). Sent only when true: the
    /// NA accepts no other value.
    /// </summary>
    [JsonPropertyName("review_required")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool ReviewRequired { get; set; }

    /// <summary>Marks the policy's capability as the emergency form of an ordinary one (1.4.0).</summary>
    [JsonPropertyName("emergency")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EmergencyCapability? Emergency { get; set; }
}

/// <summary>What a change judged DENY by a gate leads to (<see cref="BoundaryPolicyIntent.Remediation"/>, 1.4.0).</summary>
public sealed class GateRemediation
{
    /// <summary>
    /// <c>cancel</c>: the controller cancels the change once <see cref="GraceSeconds"/> have passed since the judgement;
    /// <c>alert_only</c>: the denial is recorded and its author told, and nothing is changed.
    /// </summary>
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "";

    /// <summary>How long after the judgement the change is cancelled, in seconds.</summary>
    [JsonPropertyName("grace_seconds")]
    public int GraceSeconds { get; set; }
}

/// <summary>
/// Marks a policy's capability as the emergency form of an ordinary one (<see cref="BoundaryPolicyIntent.Emergency"/>,
/// 1.4.0). The policy must require the justification parameter, every change made under it is reviewed, and what it
/// creates lives at most <see cref="MaxLifetimeSeconds"/>.
/// </summary>
public sealed class EmergencyCapability
{
    /// <summary>The ordinary capability the emergency capability performs.</summary>
    [JsonPropertyName("stands_for")]
    public string StandsFor { get; set; } = "";

    /// <summary>The request parameter that carries the justification.</summary>
    [JsonPropertyName("justification_parameter")]
    public string JustificationParameter { get; set; } = "";

    /// <summary>The longest an emergency change lives, in seconds (at least 60).</summary>
    [JsonPropertyName("max_lifetime_seconds")]
    public int MaxLifetimeSeconds { get; set; }
}

/// <summary>Which requests a policy applies to: a request matches when it matches every list that is not empty.</summary>
public sealed class PolicySelector
{
    /// <summary>Capabilities, with <c>*</c> wildcards such as <c>sp-secret.*</c>.</summary>
    [JsonPropertyName("capabilities")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? Capabilities { get; set; }

    /// <summary>Requesting sovereigns.</summary>
    [JsonPropertyName("requester_sovereign_ids")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? RequesterSovereignIds { get; set; }

    /// <summary>Providing sovereigns.</summary>
    [JsonPropertyName("provider_sovereign_ids")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? ProviderSovereignIds { get; set; }

    /// <summary>Agreements.</summary>
    [JsonPropertyName("agreement_ids")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? AgreementIds { get; set; }

    /// <summary>The basis of the request: <c>attestation</c>, <c>direct</c>, <c>agreement</c> or <c>delegation</c>.</summary>
    [JsonPropertyName("parent_kinds")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IList<string>? ParentKinds { get; set; }

    /// <summary>Request parameters and the values they must equal.</summary>
    [JsonPropertyName("parameter_equals")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, IList<object?>>? ParameterEquals { get; set; }
}

/// <summary>One gate of a policy.</summary>
public sealed class GateSpec
{
    /// <summary>The gate's ID within the policy.</summary>
    [JsonPropertyName("gate_id")]
    public string GateId { get; set; } = "";

    /// <summary>A gate type installed on the NA, such as <c>attestation_claim.v1</c> or <c>max_value.v1</c>.</summary>
    [JsonPropertyName("gate_type")]
    public string GateType { get; set; } = "";

    /// <summary>The gate's position: gates run in ascending order.</summary>
    [JsonPropertyName("order")]
    public int Order { get; set; }

    /// <summary><c>enforce</c> (the default) or <c>observe</c>: an observed failure is reported but does not deny.</summary>
    [JsonPropertyName("mode")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Mode { get; set; }

    /// <summary>The gate type's settings, such as <c>{"path": "request_parameters.lifetime_days", "max": 90}</c>.</summary>
    [JsonPropertyName("config")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IDictionary<string, object?>? Config { get; set; }

    /// <summary>True to show the gate's input in the justification proof.</summary>
    [JsonPropertyName("disclose_input")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DiscloseInput { get; set; }
}

/// <summary>
/// A boundary policy version as the NA signed and stored it (POST /admin/boundary-policies). Pass it back unchanged:
/// every field but the signature is signed.
/// </summary>
public sealed class BoundaryPolicy
{
    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The version, from 1.</summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }

    /// <summary>What the policy is for.</summary>
    [JsonPropertyName("description")]
    public string Description { get; set; } = "";

    /// <summary>Start of the policy's validity.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>End of the policy's validity.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>Which requests the policy applies to, every list present.</summary>
    [JsonPropertyName("selector")]
    public PolicySelector Selector { get; set; } = new();

    /// <summary>The gates, every field present.</summary>
    [JsonPropertyName("gates")]
    public IList<GateSpec> Gates { get; set; } = [];

    /// <summary>What a DENY by a gate leads to (1.4.0), as signed (raw, so it is passed back exactly); signed when present.</summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Remediation { get; set; }

    /// <summary>Present (true) when changes under the policy need a second holder's review (1.4.0); signed when present.</summary>
    [JsonPropertyName("review_required")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ReviewRequired { get; set; }

    /// <summary>The policy's emergency capability (1.4.0), as signed; signed when present.</summary>
    [JsonPropertyName("emergency")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Emergency { get; set; }

    /// <summary>When the NA signed this version.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>The NA's signing key ID.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's sovereign ID.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA's signature over the canonical policy.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>Returned by POST /admin/boundary-policies/validate: a dry run against the NA's installed gate types.</summary>
public sealed class PolicyValidation
{
    /// <summary>True when the intent would publish.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; set; }

    /// <summary>What would refuse it; empty when valid.</summary>
    [JsonPropertyName("issues")]
    public IList<PolicyIssue> Issues { get; set; } = [];

    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The version a publication would create.</summary>
    [JsonPropertyName("next_version")]
    public int NextVersion { get; set; }
}

/// <summary>One problem with a policy intent; publishing refuses the intent with these in the error's details.</summary>
public sealed class PolicyIssue
{
    /// <summary>The problem's code, such as <c>unknown_gate_type</c>.</summary>
    [JsonPropertyName("code")]
    public string Code { get; set; } = "";

    /// <summary>What is wrong.</summary>
    [JsonPropertyName("message")]
    public string Message { get; set; } = "";

    /// <summary>The gate the problem is in, if any.</summary>
    [JsonPropertyName("gate_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GateId { get; set; }
}

/// <summary>One stored version of a policy (GET /admin/boundary-policies and a policy's history).</summary>
public sealed class PolicyVersionSummary
{
    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The version.</summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }

    /// <summary>True when this version is active.</summary>
    [JsonPropertyName("active")]
    public bool Active { get; set; }

    /// <summary>SHA-256 hex of the signed policy (<see cref="OfflineVerifier.PolicyDigest"/>).</summary>
    [JsonPropertyName("policy_digest")]
    public string PolicyDigest { get; set; } = "";

    /// <summary>When the version was stored.</summary>
    [JsonPropertyName("created_at")]
    public string CreatedAt { get; set; } = "";

    /// <summary>When it was last activated; null when never.</summary>
    [JsonPropertyName("activated_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ActivatedAt { get; set; }

    /// <summary>When it was last deactivated; null when never.</summary>
    [JsonPropertyName("deactivated_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? DeactivatedAt { get; set; }

    /// <summary>False when the stored version no longer matches its signature or digest.</summary>
    [JsonPropertyName("integrity_ok")]
    public bool IntegrityOk { get; set; }

    /// <summary>What the policy is for.</summary>
    [JsonPropertyName("description")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; set; }

    /// <summary>Start of the version's validity.</summary>
    [JsonPropertyName("valid_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ValidFrom { get; set; }

    /// <summary>End of the version's validity.</summary>
    [JsonPropertyName("valid_until")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ValidUntil { get; set; }

    /// <summary>How many gates the version has.</summary>
    [JsonPropertyName("gate_count")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? GateCount { get; set; }

    /// <summary>True when the version's selector matches every request.</summary>
    [JsonPropertyName("global")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Global { get; set; }

    /// <summary>The signed policy; in a policy's history only.</summary>
    [JsonPropertyName("policy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public BoundaryPolicy? Policy { get; set; }
}

/// <summary>Returned by GET /admin/boundary-policies/active: the active set, its health and the enforcement mode.</summary>
public sealed class ActivePolicyStatus
{
    /// <summary><c>required</c> or <c>optional</c>: whether every boundary decision needs an active policy.</summary>
    [JsonPropertyName("enforcement")]
    public string Enforcement { get; set; } = "";

    /// <summary><c>required</c> when the NA denies a request no active policy covers (<c>BOUNDARY_POLICY_COVERAGE</c>, 1.10.0); null from an older NA.</summary>
    [JsonPropertyName("coverage")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Coverage { get; set; }

    /// <summary>False when an active policy fails verification: every policy-aware evaluation then denies.</summary>
    [JsonPropertyName("policy_set_healthy")]
    public bool PolicySetHealthy { get; set; }

    /// <summary>The active policies that fail verification, and why.</summary>
    [JsonPropertyName("problems")]
    public IList<PolicyProblem> Problems { get; set; } = [];

    /// <summary>The gate types installed on the NA.</summary>
    [JsonPropertyName("registry_gate_types")]
    public IList<string> RegistryGateTypes { get; set; } = [];

    /// <summary>The active policies.</summary>
    [JsonPropertyName("active")]
    public IList<ActivePolicy> Active { get; set; } = [];
}

/// <summary>An active policy that fails verification (<see cref="ActivePolicyStatus.Problems"/>).</summary>
public sealed class PolicyProblem
{
    /// <summary>The policy, as <c>policy_id</c> and version.</summary>
    [JsonPropertyName("policy")]
    public string Policy { get; set; } = "";

    /// <summary>Why it fails.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";
}

/// <summary>One active policy (<see cref="ActivePolicyStatus.Active"/>).</summary>
public sealed class ActivePolicy
{
    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The active version.</summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }

    /// <summary>SHA-256 hex of the signed policy.</summary>
    [JsonPropertyName("policy_digest")]
    public string PolicyDigest { get; set; } = "";

    /// <summary>Start of the version's validity.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>End of the version's validity.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>How many gates the version has.</summary>
    [JsonPropertyName("gate_count")]
    public int GateCount { get; set; }

    /// <summary>Which requests it applies to.</summary>
    [JsonPropertyName("selector")]
    public PolicySelector Selector { get; set; } = new();

    /// <summary>The signed policy.</summary>
    [JsonPropertyName("policy")]
    public BoundaryPolicy Policy { get; set; } = new();
}

/// <summary>Returned by GET /admin/boundary-policies/{policy_id}/history: every version, newest first.</summary>
public sealed class PolicyHistory
{
    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>Every version, with its signed body.</summary>
    [JsonPropertyName("versions")]
    public IList<PolicyVersionSummary> Versions { get; set; } = [];
}

/// <summary>Returned by activating or deactivating a policy version.</summary>
public sealed class PolicyActivation
{
    /// <summary>The policy's ID.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The version activated or deactivated.</summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }

    /// <summary>Activation only: the version that was active before; null when none was.</summary>
    [JsonPropertyName("previous_version")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PreviousVersion { get; set; }

    /// <summary>True after an activation, false after a deactivation.</summary>
    [JsonPropertyName("active")]
    public bool Active { get; set; }
}

/// <summary>Returned by POST /boundary-policies/verify.</summary>
public sealed class PolicyVerification
{
    /// <summary>True when the signature verifies.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; set; }

    /// <summary><c>valid</c>, or why the policy was refused, such as <c>invalid_signature</c>.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>The policy's ID, when it could be read.</summary>
    [JsonPropertyName("policy_id")]
    public string? PolicyId { get; set; }

    /// <summary>The policy's version, when it could be read.</summary>
    [JsonPropertyName("version")]
    public int? Version { get; set; }

    /// <summary>SHA-256 hex of the policy as received, when it could be read.</summary>
    [JsonPropertyName("policy_digest")]
    public string? PolicyDigest { get; set; }
}

/// <summary>The body of GET /admin/boundary-policies.</summary>
internal sealed class PolicyList
{
    [JsonPropertyName("policies")]
    public IReadOnlyList<PolicyVersionSummary> Policies { get; set; } = [];
}

// ── Health (v0.60) ────────────────────────────────────────────────────────────

/// <summary>Returned by GET /healthz: the process is alive, without checking its dependencies.</summary>
public sealed class LivenessStatus
{
    /// <summary><c>ok</c> when the process answers.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";
}

/// <summary>
/// Returned by GET /readyz: whether this NA instance can serve. <see cref="Ready"/> is false when the NA answered
/// 503 <c>service_not_ready</c>; the failing checks are then in the other properties.
/// </summary>
public sealed class Readiness
{
    /// <summary>True when the instance is ready.</summary>
    [JsonIgnore]
    public bool Ready => Status == "ready";

    /// <summary><c>ready</c>, or <c>not_ready</c> when the NA answered 503.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>
    /// The instance that answered, as host and process. From core 1.11.2 only a request signed by a
    /// read-tier operator key gets it; a probe gets <c>null</c>.
    /// </summary>
    [JsonPropertyName("instance")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Instance { get; set; }

    /// <summary><c>on</c> when several instances share one database.</summary>
    [JsonPropertyName("ha_mode")]
    public string HaMode { get; set; } = "";

    /// <summary>The database: writable at the expected schema version.</summary>
    [JsonPropertyName("database")]
    public ReadinessDatabase Database { get; set; } = new();

    /// <summary>The NA signing key this instance loaded.</summary>
    [JsonPropertyName("signing_key")]
    public ReadinessSigningKey SigningKey { get; set; } = new();

    /// <summary>The NA key's state (1.5.0): anything but <c>signing</c> is not ready.</summary>
    [JsonPropertyName("na_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ReadinessNAKey? NAKeyState { get; set; }

    /// <summary>Records due to be signed again by the current NA key, and whether that is pending.</summary>
    [JsonPropertyName("reissue")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Reissue { get; set; }

    /// <summary><c>memory</c>, or <c>database</c> when instances share the rate limits (required in HA mode).</summary>
    [JsonPropertyName("rate_limiter")]
    public string RateLimiter { get; set; } = "";

    /// <summary>The SQLite path, or the PostgreSQL URL without its password; only when ready.</summary>
    [JsonPropertyName("db_path")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DbPath { get; set; }
}

/// <summary>The database check of <see cref="Readiness"/>.</summary>
public sealed class ReadinessDatabase
{
    /// <summary><c>sqlite</c> or <c>postgres</c>.</summary>
    [JsonPropertyName("backend")]
    public string Backend { get; set; } = "";

    /// <summary>True when the database accepted a write.</summary>
    [JsonPropertyName("writable")]
    public bool Writable { get; set; }

    /// <summary>The schema version found; null when the database could not be read.</summary>
    [JsonPropertyName("schema_version")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? SchemaVersion { get; set; }

    /// <summary>The schema version this NA needs.</summary>
    [JsonPropertyName("expected_schema_version")]
    public int ExpectedSchemaVersion { get; set; }

    /// <summary>When not ready: <c>schema_version_mismatch</c> or the error's type.</summary>
    [JsonPropertyName("error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Error { get; set; }
}

/// <summary>The signing key check of <see cref="Readiness"/>.</summary>
public sealed class ReadinessSigningKey
{
    /// <summary>The NA key's ID.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>Where the key is held: <c>file</c>, <c>env</c> or <c>azure-keyvault</c>.</summary>
    [JsonPropertyName("provider")]
    public string Provider { get; set; } = "";

    /// <summary>SHA-256 (hex) of the NA public key, the same on every instance of one NA.</summary>
    [JsonPropertyName("fingerprint")]
    public string Fingerprint { get; set; } = "";
}

/// <summary>The NA key's state in <see cref="Readiness"/> (1.5.0).</summary>
public sealed class ReadinessNAKey
{
    /// <summary>
    /// <c>signing</c>; <c>pending</c>, a new key started before its succession takes effect; or <c>stopped</c>,
    /// succeeded or expired.
    /// </summary>
    [JsonPropertyName("state")]
    public string State { get; set; } = "";

    /// <summary>The key's position in the key history.</summary>
    [JsonPropertyName("key_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? KeySequence { get; set; }

    /// <summary>A pending key: when it starts signing.</summary>
    [JsonPropertyName("signs_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SignsFrom { get; set; }
}

/// <summary>Returned by GET /health: the network, its version and the state of policies and evidence.</summary>
public sealed class NAHealth
{
    /// <summary><c>healthy</c> when the NA answers.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The network's name.</summary>
    [JsonPropertyName("network")]
    public string Network { get; set; } = "";

    /// <summary>The network's version.</summary>
    [JsonPropertyName("version")]
    public string Version { get; set; } = "";

    /// <summary><c>unhealthy</c> when an active boundary policy fails verification: every policy-aware evaluation then denies.</summary>
    [JsonPropertyName("boundary_policies")]
    public string BoundaryPolicies { get; set; } = "";

    /// <summary><c>required</c> or <c>optional</c>: whether every boundary decision needs an active policy.</summary>
    [JsonPropertyName("boundary_policy_enforcement")]
    public string BoundaryPolicyEnforcement { get; set; } = "";

    /// <summary><c>required</c> when the NA denies a request no active policy covers (<c>BOUNDARY_POLICY_COVERAGE</c>, 1.10.0); null from an older NA.</summary>
    [JsonPropertyName("boundary_policy_coverage")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? BoundaryPolicyCoverage { get; set; }

    /// <summary>The evidence store's mode, such as <c>on</c> or <c>off</c>.</summary>
    [JsonPropertyName("evidence_store")]
    public string EvidenceStore { get; set; } = "";

    /// <summary>
    /// The contract bundle the NA was built with (1.11.0): its version and <c>contract_digest</c>. When this SDK
    /// refuses a record with an unknown field, the two say which contract the NA speaks. Null from an older NA.
    /// </summary>
    [JsonPropertyName("contract_bundle")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public NAContractBundle? ContractBundle { get; set; }
}

/// <summary>The contract bundle an NA reports in GET /health (<see cref="NAHealth.ContractBundle"/>, 1.11.0).</summary>
public sealed class NAContractBundle
{
    /// <summary>The bundle's version: the core release it was published with.</summary>
    [JsonPropertyName("bundle_version")]
    public string BundleVersion { get; set; } = "";

    /// <summary>The digest of the contract itself (<c>sha256:</c>…): two bundles with the same digest carry the same contract.</summary>
    [JsonPropertyName("contract_digest")]
    public string ContractDigest { get; set; } = "";
}

/// <summary>The readiness of one configured endpoint (<see cref="HealthClient.Endpoints"/>).</summary>
public sealed class EndpointReadiness
{
    /// <summary>The endpoint probed.</summary>
    [JsonPropertyName("base_url")]
    public string BaseUrl { get; set; } = "";

    /// <summary>True when the endpoint answered; false also when it answered 200 with a body that is not strict JSON.</summary>
    [JsonPropertyName("reachable")]
    public bool Reachable { get; set; }

    /// <summary>True when it answered ready.</summary>
    [JsonPropertyName("ready")]
    public bool Ready { get; set; }

    /// <summary>Its readiness checks, when it sent them.</summary>
    [JsonPropertyName("readiness")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Readiness? Readiness { get; set; }

    /// <summary>Why it is not ready: the HTTP status, or the connection error.</summary>
    [JsonPropertyName("error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Error { get; set; }
}

// ── NA key history (v1.5.0) ───────────────────────────────────────────────────

/// <summary>
/// Returned by GET /na/key-history: the signed genesis block, every key succession and each key's validity. It
/// proves nothing by itself: <see cref="NetworkAuthorityClient.VerifiedKeyHistory"/> rebuilds the history from the
/// root key the caller holds.
/// </summary>
public sealed class KeyHistoryView
{
    /// <summary>The NA's sovereign ID.</summary>
    [JsonPropertyName("sovereign_id")]
    public string SovereignId { get; set; } = "";

    /// <summary>The root key the NA names: compare it with the one you hold, never trust it alone.</summary>
    [JsonPropertyName("root_public_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? RootPublicKey { get; set; }

    /// <summary>How long after a succession the outgoing key is still accepted, in seconds.</summary>
    [JsonPropertyName("handover_seconds")]
    public int HandoverSeconds { get; set; }

    /// <summary>The signed genesis block, as received.</summary>
    [JsonPropertyName("genesis")]
    public JsonElement Genesis { get; set; }

    /// <summary>The signed key successions, oldest first, as received.</summary>
    [JsonPropertyName("successions")]
    public JsonElement Successions { get; set; }

    /// <summary>Each key and its validity, as the NA computes it.</summary>
    [JsonPropertyName("keys")]
    public IList<KeyHistoryKey> Keys { get; set; } = [];

    /// <summary>The key sequence of the key this NA signs with now.</summary>
    [JsonPropertyName("signing_key_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public int? SigningKeySequence { get; set; }

    /// <summary>The NA's vouching grace in seconds (1.8.0). Unsigned: verification takes it only to shorten the grace.</summary>
    [JsonPropertyName("vouching_grace_seconds")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? VouchingGraceSeconds { get; set; }
}

/// <summary>One key of <see cref="KeyHistoryView"/>, as the NA describes it.</summary>
public sealed class KeyHistoryKey
{
    /// <summary>True for the key the NA signs with now.</summary>
    [JsonPropertyName("current")]
    public bool Current { get; set; }

    /// <summary>The key's ID.</summary>
    [JsonPropertyName("key_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? KeyId { get; set; }

    /// <summary>The key's position in the history, from 1 for the genesis key.</summary>
    [JsonPropertyName("key_sequence")]
    public int KeySequence { get; set; }

    /// <summary>The key's public key (base64).</summary>
    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";

    /// <summary>When the next key took effect; null while this key is current.</summary>
    [JsonPropertyName("succeeded_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? SucceededAt { get; set; }

    /// <summary>When the key became valid; null for the genesis key.</summary>
    [JsonPropertyName("valid_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ValidFrom { get; set; }

    /// <summary>The key's declared end of validity.</summary>
    [JsonPropertyName("valid_to")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ValidTo { get; set; }

    /// <summary>True when <see cref="ValidTo"/> is enforced: only for a key named by a succession.</summary>
    [JsonPropertyName("valid_to_enforced")]
    public bool ValidToEnforced { get; set; }
}

/// <summary>The outcomes an executor records (<see cref="ExecutionEvidence.Outcome"/>).</summary>
public static class ExecutionOutcomes
{
    /// <summary>The action completed.</summary>
    public const string Success = "success";
    /// <summary>The action failed; nothing changed.</summary>
    public const string Failure = "failure";
    /// <summary>The action completed in part.</summary>
    public const string Partial = "partial";
}

/// <summary>What an execution did to its resource (<see cref="ExecutionEvidence.ResourceAction"/>).</summary>
public static class ResourceActions
{
    /// <summary>The resource was created.</summary>
    public const string Create = "create";
    /// <summary>The resource's credential was replaced.</summary>
    public const string Rotate = "rotate";
    /// <summary>The resource was revoked.</summary>
    public const string Revoke = "revoke";
    /// <summary>The resource was changed otherwise.</summary>
    public const string Update = "update";
    /// <summary>The resource was deleted.</summary>
    public const string Delete = "delete";
}

/// <summary>
/// An executor's signed record of one execution under a decision (Python <c>ExecutionEvidence</c>), built by
/// <see cref="ExecutionRecorder"/> and submitted with <see cref="EvidenceStoreClient.Submit"/>. Records under one
/// decision form a chain (<see cref="SequenceNo"/>, <see cref="PrevEvidenceDigest"/>); since v0.59 a record may also
/// name the resource it acted on and link to the resource's previous record from any decision.
/// <para>
/// Metadata only: identifiers and settings, never a secret value. The resource fields are left out when null, as the
/// NA signs them; every other nullable field is written as null, so a record passed back keeps its signed form.
/// </para>
/// </summary>
public sealed class ExecutionEvidence
{
    /// <summary>The record's ID (a UUID); a resubmission with the same ID and content is a duplicate.</summary>
    [JsonPropertyName("evidence_id")]
    public string EvidenceId { get; set; } = "";

    /// <summary>Position under the decision, from 1.</summary>
    [JsonPropertyName("sequence_no")]
    public long SequenceNo { get; set; }

    /// <summary>The decision that authorized the execution.</summary>
    [JsonPropertyName("decision_id")]
    public string DecisionId { get; set; } = "";

    /// <summary>The decision's context record.</summary>
    [JsonPropertyName("context_id")]
    public string ContextId { get; set; } = "";

    /// <summary>The agreement or attestation the decision ran under.</summary>
    [JsonPropertyName("agreement_id")]
    public string AgreementId { get; set; } = "";

    /// <summary>The sovereign that executed; its signing key must be registered for it.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>The capability executed: the decision's capability.</summary>
    [JsonPropertyName("executed_capability")]
    public string ExecutedCapability { get; set; } = "";

    /// <summary>What was used, as metadata (an object); the NA refuses secret material in it.</summary>
    [JsonPropertyName("execution_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ExecutionParameters { get; set; }

    /// <summary>When it was executed, in canonical form; never before the decision.</summary>
    [JsonPropertyName("executed_at")]
    public string ExecutedAt { get; set; } = "";

    /// <summary>A value of <see cref="ExecutionOutcomes"/>.</summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; set; } = "";

    /// <summary>A short description of the outcome, or null; counts toward the metadata limit.</summary>
    [JsonPropertyName("outcome_detail")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? OutcomeDetail { get; set; }

    /// <summary>The digest of the previous record under the decision; null for the first.</summary>
    [JsonPropertyName("prev_evidence_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? PrevEvidenceDigest { get; set; }

    /// <summary>The resource acted on, such as <c>kv:vault/secret</c>: an identifier, never a value (v0.59).</summary>
    [JsonPropertyName("resource_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceId { get; set; }

    /// <summary>A value of <see cref="ResourceActions"/>; set with <see cref="ResourceId"/>.</summary>
    [JsonPropertyName("resource_action")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceAction { get; set; }

    /// <summary>Position in the resource's history across decisions, from 1; set with <see cref="ResourceId"/>.</summary>
    [JsonPropertyName("resource_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ResourceSequence { get; set; }

    /// <summary>The digest of the resource's previous record; null for its first.</summary>
    [JsonPropertyName("prev_resource_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PrevResourceDigest { get; set; }

    /// <summary>The executor's signature, <c>{"key_id", "sig"}</c>, over the record without it; undefined until signed.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>Where the next record of a resource must link: the position and digest of its latest record.</summary>
public sealed class ResourceHead
{
    /// <summary>The latest record's position on the resource chain.</summary>
    [JsonPropertyName("resource_sequence")]
    public long ResourceSequence { get; set; }

    /// <summary>The latest record's digest (<see cref="ExecutionRecorder.Digest"/>).</summary>
    [JsonPropertyName("record_digest")]
    public string RecordDigest { get; set; } = "";
}

/// <summary>Returned by GET /admin/evidence/resource-heads/&lt;resource_id&gt;: the NA's head of one resource chain.</summary>
public sealed class StoredResourceHead
{
    /// <summary>The resource.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>The head's position on the resource chain.</summary>
    [JsonPropertyName("resource_sequence")]
    public long ResourceSequence { get; set; }

    /// <summary>The head's digest: what the next record's <c>prev_resource_digest</c> must be.</summary>
    [JsonPropertyName("record_digest")]
    public string RecordDigest { get; set; } = "";

    /// <summary>
    /// v1.6.0: what the head is, <c>execution</c>, <c>grant_execution</c> or <c>retention_checkpoint</c> (retention
    /// removed every stored record); absent from an older NA.
    /// </summary>
    [JsonPropertyName("entry_kind")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EntryKind { get; set; }

    /// <summary>v1.6.0: the head's <c>evidence_id</c> or <c>use_id</c>; null for a retention checkpoint.</summary>
    [JsonPropertyName("record_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordId { get; set; }

    /// <summary>The head as the next record links to it.</summary>
    public ResourceHead ToHead() => new() { ResourceSequence = ResourceSequence, RecordDigest = RecordDigest };
}

/// <summary>
/// The evidence store's envelope of one entry (Python <c>EvidenceStoreEntry</c>). Every entry commits to the one
/// before it; the fields after <see cref="PayloadDigest"/> index the payload for search.
/// </summary>
public sealed class EvidenceStoreEntry
{
    /// <summary>The entry's position in the store, from 1.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary>What the payload is, such as <c>decision</c>, <c>execution</c> or <c>break_glass</c>.</summary>
    [JsonPropertyName("entry_kind")]
    public string EntryKind { get; set; } = "";

    /// <summary>When the NA stored the entry.</summary>
    [JsonPropertyName("recorded_at")]
    public string RecordedAt { get; set; } = "";

    /// <summary>SHA-256 hex of the payload's canonical JSON.</summary>
    [JsonPropertyName("payload_digest")]
    public string PayloadDigest { get; set; } = "";

    /// <summary>The previous entry's digest; null for the first entry.</summary>
    [JsonPropertyName("prev_entry_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? PrevEntryDigest { get; set; }

    /// <summary>The decision the entry belongs to, when it has one.</summary>
    [JsonPropertyName("decision_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? DecisionId { get; set; }

    /// <summary>The decision's context record, when it has one.</summary>
    [JsonPropertyName("context_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ContextId { get; set; }

    /// <summary>The vendor (attestation subject), when known.</summary>
    [JsonPropertyName("vendor_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? VendorId { get; set; }

    /// <summary>The attestation the decision rested on, when it had one.</summary>
    [JsonPropertyName("attestation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? AttestationId { get; set; }

    /// <summary>The capability requested or executed.</summary>
    [JsonPropertyName("capability")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? Capability { get; set; }

    /// <summary><c>authorized</c> or <c>denied</c> for a decision; the executor's outcome for an execution.</summary>
    [JsonPropertyName("outcome")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? Outcome { get; set; }

    /// <summary>The execution record's ID, for an execution.</summary>
    [JsonPropertyName("evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? EvidenceId { get; set; }

    /// <summary>The executor, for an execution.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ExecutorSovereignId { get; set; }

    /// <summary>The execution record's position under its decision.</summary>
    [JsonPropertyName("exec_sequence_no")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? ExecSequenceNo { get; set; }

    /// <summary>The resource acted on, when the record names one.</summary>
    [JsonPropertyName("resource_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ResourceId { get; set; }

    /// <summary>What was done to the resource.</summary>
    [JsonPropertyName("resource_action")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? ResourceAction { get; set; }

    /// <summary>The record's position on the resource chain.</summary>
    [JsonPropertyName("resource_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? ResourceSequence { get; set; }

    /// <summary>v1.3.0, left out when absent: the ID of a record other than a decision or execution.</summary>
    [JsonPropertyName("record_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordId { get; set; }

    /// <summary>v1.3.0, left out when absent: the observation or break-glass record a judgement judges.</summary>
    [JsonPropertyName("subject_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SubjectId { get; set; }

    /// <summary>v1.3.0, left out when absent: the execution record a judgement matched.</summary>
    [JsonPropertyName("matched_evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MatchedEvidenceId { get; set; }

    /// <summary>v1.3.0, left out when absent: an observation's position among the resource's observations.</summary>
    [JsonPropertyName("observation_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ObservationSequence { get; set; }
}

/// <summary>One stored entry with its payload, as search and export return it (schema <c>gm.evidence.event</c>).</summary>
public sealed class EvidenceEvent
{
    /// <summary>Always <c>gm.evidence.event</c>.</summary>
    [JsonPropertyName("schema")]
    public string Schema { get; set; } = "";

    /// <summary>Always 1.</summary>
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; set; }

    /// <summary>The store's envelope.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the envelope's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";

    /// <summary>
    /// The stored record as signed, such as an <see cref="ExecutionEvidence"/> for an <c>execution</c> entry. Read it
    /// with <c>Deserialize&lt;ExecutionEvidence&gt;(Auth.SerializerOptions)</c>, or verify it as received.
    /// </summary>
    [JsonPropertyName("payload")]
    public JsonElement Payload { get; set; }
}

/// <summary>Returned by GET /admin/evidence: one page of matching entries.</summary>
public sealed class EvidenceSearchResult
{
    /// <summary>The number of entries on this page.</summary>
    [JsonPropertyName("count")]
    public int Count { get; set; }

    /// <summary>The cursor for the next page (<see cref="EvidenceSearchParams.AfterSequence"/>); null on the last.</summary>
    [JsonPropertyName("next_after_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? NextAfterSequence { get; set; }

    /// <summary>The entries, in store order.</summary>
    [JsonPropertyName("entries")]
    public List<EvidenceEvent> Entries { get; set; } = [];
}

/// <summary>Filters for <see cref="EvidenceStoreClient.Search"/>; every filter left null matches everything.</summary>
public sealed class EvidenceSearchParams
{
    /// <summary>The vendor (attestation subject).</summary>
    public string? VendorId { get; init; }
    /// <summary>The attestation a decision rested on.</summary>
    public string? AttestationId { get; init; }
    /// <summary>The capability requested or executed.</summary>
    public string? Capability { get; init; }
    /// <summary>The resource acted on.</summary>
    public string? ResourceId { get; init; }
    /// <summary><c>authorized</c> or <c>denied</c> for decisions; the executor's outcome for executions.</summary>
    public string? Outcome { get; init; }
    /// <summary>The entry kind, such as <c>execution</c>.</summary>
    public string? EntryKind { get; init; }
    /// <summary>The decision.</summary>
    public string? DecisionId { get; init; }
    /// <summary>v1.6.0: a grant's uses and its revocation.</summary>
    public string? GrantId { get; init; }
    /// <summary>The earliest <c>recorded_at</c>, ISO 8601.</summary>
    public string? Since { get; init; }
    /// <summary>The latest <c>recorded_at</c>, ISO 8601.</summary>
    public string? Until { get; init; }
    /// <summary>Entries after this store sequence: the paging cursor.</summary>
    public long? AfterSequence { get; init; }
    /// <summary>1 to 1000 entries a page; the NA's default is 100.</summary>
    public int? Limit { get; init; }
}

/// <summary>
/// The latest state of one resource, from its stored execution evidence and (1.3.1) break-glass records
/// (<see cref="EvidenceStoreClient.ResourceStates"/>), for reconciliation against a cloud inventory.
/// </summary>
public sealed class ResourceState
{
    /// <summary>The resource.</summary>
    public string ResourceId { get; init; } = "";
    /// <summary>The newest execution record's position on the resource chain; 0 with only break-glass records.</summary>
    public long ResourceSequence { get; init; }
    /// <summary>The newest execution record's digest; empty with only break-glass records.</summary>
    public string RecordDigest { get; init; } = "";
    /// <summary>The latest change's action.</summary>
    public string? LastAction { get; init; }
    /// <summary>The latest change's outcome.</summary>
    public string LastOutcome { get; init; } = "";
    /// <summary>The action of the latest change that succeeded.</summary>
    public string? LastSuccessAction { get; init; }
    /// <summary>The parameters of the latest change that succeeded; undefined when none did.</summary>
    public JsonElement LastSuccessParameters { get; init; }
    /// <summary>When the latest change was made.</summary>
    public string LastExecutedAt { get; init; } = "";
    /// <summary>The newest execution record's decision; empty with only break-glass records.</summary>
    public string LastDecisionId { get; init; } = "";
    /// <summary>The break-glass record of the latest change, when it was one (1.3.1).</summary>
    public string? LastBreakGlassId { get; init; }
}

/// <summary>A key to register with <see cref="EvidenceStoreClient.RegisterExecutorKey"/> (privileged).</summary>
public sealed class RegisterExecutorKeyRequest
{
    /// <summary>The key's ID, as the records it signs name it.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>The raw 32-byte Ed25519 public key, base64.</summary>
    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";

    /// <summary>The sovereign the key signs for.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>v1.3.0: <c>executor</c> (the NA's default when null) or <c>observer</c>, which signs observations only.</summary>
    [JsonPropertyName("role")]
    public string? Role { get; set; }

    /// <summary>
    /// v1.3.0: the key signs only for resources whose ID starts with this (1 to 256 characters); null for any. The NA
    /// refuses a record of such a key without a resource or outside the prefix (<c>evidence_out_of_scope</c>).
    /// </summary>
    [JsonPropertyName("resource_prefix")]
    public string? ResourcePrefix { get; set; }
}

/// <summary>Returned by registering an executor key, and by retiring one.</summary>
public sealed class ExecutorKeyState
{
    /// <summary>The key's ID.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>The sovereign the key signs for; null in the answer to a retirement, which does not send it.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ExecutorSovereignId { get; set; }

    /// <summary>True while the key is not retired.</summary>
    [JsonPropertyName("active")]
    public bool Active { get; set; }

    /// <summary>v1.3.0: <c>executor</c> or <c>observer</c>.</summary>
    [JsonPropertyName("role")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Role { get; set; }

    /// <summary>v1.3.0, left out when absent: the prefix the key is limited to.</summary>
    [JsonPropertyName("resource_prefix")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourcePrefix { get; set; }
}

/// <summary>Returned by POST /evidence/execution.</summary>
public sealed class EvidenceSubmission
{
    /// <summary><c>recorded</c>, or <c>duplicate</c> for an identical resubmission: safe to retry.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The store's envelope of the record.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the envelope's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";
}

// ── Evidence store reads and administration (1.9.0) ─────────────────────────

/// <summary>A page of <see cref="EvidenceStoreClient.Export"/> or <see cref="EvidenceStoreClient.ExportText"/>.</summary>
public sealed class EvidenceExportParams
{
    /// <summary>Entries after this store sequence; the NA's default is 0, the start of the store.</summary>
    public long? SinceSequence { get; init; }
    /// <summary>1 to 1000 entries a page; the NA's default is 1000.</summary>
    public int? Limit { get; init; }
}

/// <summary>
/// Returned by GET /admin/evidence/status: the store's mode, size and position. With the store off the NA sends only
/// <see cref="EvidenceStore"/> and <see cref="RetentionCheckpoint"/>; a field it leaves out reads as null.
/// </summary>
public sealed class EvidenceStoreStatus
{
    /// <summary><c>on</c> or <c>off</c>.</summary>
    [JsonPropertyName("evidence_store")]
    public string EvidenceStore { get; set; } = "";

    /// <summary>The number of stored entries.</summary>
    [JsonPropertyName("entries")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? Entries { get; set; }

    /// <summary>The last entry's position; null for an empty store.</summary>
    [JsonPropertyName("last_store_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? LastStoreSequence { get; set; }

    /// <summary>How many submissions the NA refused.</summary>
    [JsonPropertyName("rejections")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? Rejections { get; set; }

    /// <summary>Executor and observer keys not retired.</summary>
    [JsonPropertyName("active_executor_keys")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ActiveExecutorKeys { get; set; }

    /// <summary>
    /// The last position the latest retention checkpoint removed (its <see cref="GenesisMesh.RetentionCheckpoint.RemovedThroughSequence"/>);
    /// null before the first retention. Read the checkpoint itself with <see cref="EvidenceStoreClient.LatestCheckpoint"/>.
    /// </summary>
    [JsonPropertyName("retention_checkpoint")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? RetentionCheckpoint { get; set; }

    /// <summary>v1.2.0: the latest store anchor; null before the first.</summary>
    [JsonPropertyName("latest_anchor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public LatestAnchor? LatestAnchor { get; set; }

    /// <summary>v1.2.0: entries after the latest anchor.</summary>
    [JsonPropertyName("unanchored_entries")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? UnanchoredEntries { get; set; }

    /// <summary>v1.3.1: why this instance cannot anchor (the latest anchor is dated ahead of its clock); null when it can.</summary>
    [JsonPropertyName("anchoring_blocked")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AnchoringBlocked { get; set; }

    /// <summary>v1.3.0: observations and break-glass records not judged yet. They hold retention back.</summary>
    [JsonPropertyName("unjudged_records")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? UnjudgedRecords { get; set; }

    /// <summary>v1.3.1, with out-of-band records on: when the policy history starts; null before it does.</summary>
    [JsonPropertyName("policy_history_started")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PolicyHistoryStarted { get; set; }

    /// <summary>v1.3.1, with out-of-band records on: whether changes can be judged against the registry.</summary>
    [JsonPropertyName("registry_healthy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? RegistryHealthy { get; set; }

    /// <summary>v1.3.1, with out-of-band records on: what keeps the registry from being healthy.</summary>
    [JsonPropertyName("registry_problems")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? RegistryProblems { get; set; }

    /// <summary>v1.4.0: <c>on</c> when the NA records remediations and reviews.</summary>
    [JsonPropertyName("evidence_remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EvidenceRemediation { get; set; }

    /// <summary>v1.4.0, with those records on: the number of remediations in each state, and <c>review_pending</c>.</summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, long>? Remediation { get; set; }

    /// <summary>v1.6.0: <c>on</c> when the NA issues pre-issued capability grants and records their uses.</summary>
    [JsonPropertyName("evidence_grants")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EvidenceGrants { get; set; }

    /// <summary>v1.6.0, with grants on: the grants issued.</summary>
    [JsonPropertyName("grants_issued")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? GrantsIssued { get; set; }

    /// <summary>v1.6.0, with grants on: the grants neither revoked nor ended.</summary>
    [JsonPropertyName("grants_active")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? GrantsActive { get; set; }

    /// <summary>v1.6.0, with grants on: the grants revoked.</summary>
    [JsonPropertyName("grants_revoked")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? GrantsRevoked { get; set; }

    /// <summary>v1.6.0, with grants on: the grant uses admitted.</summary>
    [JsonPropertyName("grant_uses")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? GrantUses { get; set; }
}

/// <summary>The latest store anchor, as <see cref="EvidenceStoreStatus.LatestAnchor"/> reports it (v1.2.0).</summary>
public sealed class LatestAnchor
{
    /// <summary>The anchor's position in the anchor chain, from 1.</summary>
    [JsonPropertyName("anchor_sequence")]
    public long AnchorSequence { get; set; }

    /// <summary>The store position it signs.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary>When the NA signed it.</summary>
    [JsonPropertyName("anchored_at")]
    public string AnchoredAt { get; set; } = "";
}

/// <summary>
/// The NA's verification of stored entries (GET /admin/evidence/verify, and with each resource and vendor history):
/// the envelopes, the store chain, every signature, and the decision and resource chains.
/// </summary>
public sealed class EvidenceStoreVerification
{
    /// <summary>True when nothing failed.</summary>
    [JsonPropertyName("verified")]
    public bool Verified { get; set; }

    /// <summary>The entries checked.</summary>
    [JsonPropertyName("checked_entries")]
    public long CheckedEntries { get; set; }

    /// <summary>The decisions among them.</summary>
    [JsonPropertyName("decisions")]
    public long Decisions { get; set; }

    /// <summary>The execution records among them.</summary>
    [JsonPropertyName("executions")]
    public long Executions { get; set; }

    /// <summary>What failed, in store order; empty when <see cref="Verified"/>.</summary>
    [JsonPropertyName("failures")]
    public List<EvidenceVerificationFailure> Failures { get; set; } = [];

    /// <summary>v1.3.0: the observations among them; sent when not 0.</summary>
    [JsonPropertyName("observations")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Observations { get; set; }

    /// <summary>v1.3.0: the break-glass records among them; sent when not 0.</summary>
    [JsonPropertyName("break_glass")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long BreakGlass { get; set; }

    /// <summary>v1.3.0: the judgements among them; sent when not 0.</summary>
    [JsonPropertyName("judgements")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Judgements { get; set; }

    /// <summary>v1.3.0: the quarantine entries among them; sent when not 0.</summary>
    [JsonPropertyName("quarantined")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Quarantined { get; set; }

    /// <summary>v1.4.0: the remediation records among them; sent when not 0.</summary>
    [JsonPropertyName("remediations")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Remediations { get; set; }

    /// <summary>v1.4.0: the review records among them; sent when not 0.</summary>
    [JsonPropertyName("reviews")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Reviews { get; set; }

    /// <summary>v1.5.0: the NA key successions among them; sent when not 0.</summary>
    [JsonPropertyName("key_successions")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long KeySuccessions { get; set; }

    /// <summary>v1.5.0: the archive records among them; sent when not 0.</summary>
    [JsonPropertyName("archives")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Archives { get; set; }

    /// <summary>v1.6.0: the capability grants among them; sent when not 0.</summary>
    [JsonPropertyName("grants")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long Grants { get; set; }

    /// <summary>v1.6.0: the grant uses among them; sent when not 0.</summary>
    [JsonPropertyName("grant_executions")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long GrantExecutions { get; set; }

    /// <summary>v1.6.0: the grant revocations among them; sent when not 0.</summary>
    [JsonPropertyName("grant_revocations")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public long GrantRevocations { get; set; }

    /// <summary>
    /// v1.2.0: how the entries tie to the NA's store anchors. Sent with the whole store's verification
    /// (<see cref="EvidenceStoreClient.Verify"/>), not with a history; offline, <see cref="OfflineVerifier.CheckEventsAgainstAnchors"/>
    /// fills it.
    /// </summary>
    [JsonPropertyName("anchors")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AnchorSummary? Anchors { get; set; }

    /// <summary>v1.2.0: findings that do not fail verification, such as <c>unsigned_field</c>; null when there are none.</summary>
    [JsonPropertyName("warnings")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<EvidenceVerificationFailure>? Warnings { get; set; }
}

/// <summary>One finding of an <see cref="EvidenceStoreVerification"/>.</summary>
public sealed class EvidenceVerificationFailure
{
    /// <summary>The entry's position; null for a finding about no one entry, such as the retention checkpoint's.</summary>
    [JsonPropertyName("store_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? StoreSequence { get; set; }

    /// <summary>Why, as every implementation names it, such as <c>store_chain_break</c> or <c>invalid_signature</c>.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>More about it; may be empty.</summary>
    [JsonPropertyName("detail")]
    public string Detail { get; set; } = "";
}

/// <summary>How a run of entries ties to the store anchors (<see cref="EvidenceStoreVerification.Anchors"/>, v1.2.0).</summary>
public sealed class AnchorSummary
{
    /// <summary>The anchors checked.</summary>
    [JsonPropertyName("anchors_checked")]
    public long AnchorsChecked { get; set; }

    /// <summary>
    /// The anchors that name an entry of the run by its digest, the anchor of the entry right before the run included
    /// when the run continues from it.
    /// </summary>
    [JsonPropertyName("anchors_matched")]
    public long AnchorsMatched { get; set; }

    /// <summary>The anchors of entries before the run, but the one of the entry right before its first.</summary>
    [JsonPropertyName("anchors_before_export")]
    public long AnchorsBeforeExport { get; set; }

    /// <summary>The anchors after its last entry: history the run stops short of.</summary>
    [JsonPropertyName("anchors_after_export")]
    public long AnchorsAfterExport { get; set; }

    /// <summary>
    /// True when the run starts at entry 1, right after a retention checkpoint it holds, or (offline, with
    /// <see cref="AnchorCheckOptions.FromAnchor"/>) right after a held anchor it continues from.
    /// </summary>
    [JsonPropertyName("linked_start")]
    public bool LinkedStart { get; set; }

    /// <summary>The last position a matched anchor covers; null when none matched.</summary>
    [JsonPropertyName("anchored_through_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? AnchoredThroughSequence { get; set; }

    /// <summary>The run's entries after the last matched anchor.</summary>
    [JsonPropertyName("unanchored_entries")]
    public long UnanchoredEntries { get; set; }

    /// <summary>The NA's own anchors verified as a chain; sent by the NA's verify route only.</summary>
    [JsonPropertyName("chain")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AnchorVerification? Chain { get; set; }
}

/// <summary>
/// A signed statement of the evidence store's head (<c>GET /admin/evidence/anchors</c>, v1.2.0): the NA signs the head's
/// store position and entry digest, and anchors form their own chain. Copies kept out of the operator's reach prove an
/// export holds every entry they cover (<see cref="OfflineVerifier.VerifyStoreAnchors"/>,
/// <see cref="OfflineVerifier.CheckEventsAgainstAnchors"/>).
/// </summary>
public sealed class StoreAnchor
{
    /// <summary>The anchor's gap-free position in the anchor chain, from 1.</summary>
    [JsonPropertyName("anchor_sequence")]
    public long AnchorSequence { get; set; }

    /// <summary>The NA's sovereign: its genesis block's <c>network_name</c>.</summary>
    [JsonPropertyName("sovereign_id")]
    public string SovereignId { get; set; } = "";

    /// <summary>The anchored head's <c>store_sequence</c>.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary>The anchored head's entry digest.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";

    /// <summary>When the NA signed the anchor (UTC), as received.</summary>
    [JsonPropertyName("anchored_at")]
    public string AnchoredAt { get; set; } = "";

    /// <summary>The previous anchor's digest (<see cref="OfflineVerifier.AnchorDigest"/>); null for the first.</summary>
    [JsonPropertyName("previous_anchor_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PreviousAnchorDigest { get; set; }

    /// <summary>The NA key's ID.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature over <see cref="OfflineVerifier.AnchorCanonical"/>, as received.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>A page of the anchors route (<see cref="EvidenceStoreClient.Anchors"/>).</summary>
public sealed class AnchorPageParams
{
    /// <summary>Anchors after this <c>anchor_sequence</c>, 0 or more: the previous page's <see cref="AnchorPage.NextAfterAnchor"/>.</summary>
    public long? AfterAnchor { get; init; }

    /// <summary>1 to 1000 anchors a page; the NA's default is 100.</summary>
    public int? Limit { get; init; }
}

/// <summary>One page of the NA's store anchors, in order (<c>GET /admin/evidence/anchors</c>, v1.2.0).</summary>
public sealed class AnchorPage
{
    /// <summary>How many anchors this page holds.</summary>
    [JsonPropertyName("count")]
    public long Count { get; set; }

    /// <summary>The next page's <see cref="AnchorPageParams.AfterAnchor"/>; null on the last page.</summary>
    [JsonPropertyName("next_after_anchor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? NextAfterAnchor { get; set; }

    /// <summary>The anchors, in <c>anchor_sequence</c> order.</summary>
    [JsonPropertyName("anchors")]
    public List<StoreAnchor> Anchors { get; set; } = [];
}

/// <summary>
/// <c>POST /admin/evidence/anchors</c> (v1.2.0): the store's head signed now (<c>anchored</c>), or the latest anchor while
/// the head has not moved (<c>unchanged</c>).
/// </summary>
public sealed class AnchorResult
{
    /// <summary>The anchor; null for an empty store.</summary>
    [JsonPropertyName("anchor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public StoreAnchor? Anchor { get; set; }

    /// <summary><c>anchored</c> or <c>unchanged</c>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";
}

/// <summary>
/// The range of an audit pack (<see cref="EvidenceStoreClient.AuditPack"/>, v1.5.0), every bound optional: the
/// range widens to the anchors around it, and ends at the last anchor that fits.
/// </summary>
public sealed class AuditPackParams
{
    /// <summary>The first store position, 1 or more.</summary>
    public long? FromSequence { get; init; }

    /// <summary>The range starts at the first entry recorded at or after this time (the pack's <c>period_from</c>).</summary>
    public DateTimeOffset? Since { get; init; }

    /// <summary>The last store position the range may end at, 1 or more.</summary>
    public long? UntilSequence { get; init; }

    /// <summary>The range ends at the last anchor signed at or before this time (the pack's <c>period_until</c>).</summary>
    public DateTimeOffset? Until { get; init; }
}

/// <summary>A run of store anchors verified as a chain: signatures, links and heads that never go back (v1.2.0).</summary>
public sealed class AnchorVerification
{
    /// <summary>True when nothing failed.</summary>
    [JsonPropertyName("verified")]
    public bool Verified { get; set; }

    /// <summary>The anchors checked.</summary>
    [JsonPropertyName("checked_anchors")]
    public long CheckedAnchors { get; set; }

    /// <summary>The first anchor's position; null without anchors.</summary>
    [JsonPropertyName("first_anchor_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? FirstAnchorSequence { get; set; }

    /// <summary>The last anchor's position; null without anchors.</summary>
    [JsonPropertyName("last_anchor_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? LastAnchorSequence { get; set; }

    /// <summary>The highest store position the anchors sign; null without anchors.</summary>
    [JsonPropertyName("anchored_through_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? AnchoredThroughSequence { get; set; }

    /// <summary>What failed.</summary>
    [JsonPropertyName("failures")]
    public List<AnchorFailure> Failures { get; set; } = [];
}

/// <summary>One finding of an <see cref="AnchorVerification"/>.</summary>
public sealed class AnchorFailure
{
    /// <summary>The anchor's position; null for a finding about no one anchor.</summary>
    [JsonPropertyName("anchor_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public long? AnchorSequence { get; set; }

    /// <summary>Why, such as <c>anchor_chain_break</c> or <c>anchor_invalid_signature</c>.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>More about it; may be empty.</summary>
    [JsonPropertyName("detail")]
    public string Detail { get; set; } = "";
}

/// <summary>
/// Returned by GET /admin/evidence/resources/&lt;resource_id&gt;: one resource's records, the decisions they rest on
/// and (v1.3.0) its changes outside the governed path, as the NA verified them.
/// </summary>
public sealed class ResourceHistory
{
    /// <summary>The resource.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>
    /// v0.63.1: true when the resource has more records than one response holds (10,000); the history then holds the
    /// oldest. Read the rest through the export, and the chain's head with <see cref="EvidenceStoreClient.ResourceHead"/>.
    /// </summary>
    [JsonPropertyName("truncated")]
    public bool Truncated { get; set; }

    /// <summary>The entries, in store order.</summary>
    [JsonPropertyName("entries")]
    public List<EvidenceEvent> Entries { get; set; } = [];

    /// <summary>
    /// The NA's verification of <see cref="Entries"/>. A history is not a run of the store, so the store chain is
    /// checked only between adjacent positions.
    /// </summary>
    [JsonPropertyName("verification")]
    public EvidenceStoreVerification Verification { get; set; } = new();
}

/// <summary>
/// Returned by GET /admin/evidence/vendors/&lt;vendor_id&gt;: a vendor's decisions and the evidence under them, as the
/// NA verified them.
/// </summary>
public sealed class VendorHistory
{
    /// <summary>The vendor (attestation subject).</summary>
    [JsonPropertyName("vendor_id")]
    public string VendorId { get; set; } = "";

    /// <summary>v0.63.1: true when the vendor has more decisions than one response holds (10,000); it then holds the oldest.</summary>
    [JsonPropertyName("truncated")]
    public bool Truncated { get; set; }

    /// <summary>The entries, in store order.</summary>
    [JsonPropertyName("entries")]
    public List<EvidenceEvent> Entries { get; set; } = [];

    /// <summary>The NA's verification of <see cref="Entries"/>, as for a <see cref="ResourceHistory"/>.</summary>
    [JsonPropertyName("verification")]
    public EvidenceStoreVerification Verification { get; set; } = new();
}

/// <summary>A registered executor or observer key, retired or not (<see cref="EvidenceStoreClient.ListExecutorKeys"/>).</summary>
public sealed class ExecutorKeyRecord
{
    /// <summary>The key's ID, as the records it signs name it.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>The raw 32-byte Ed25519 public key, base64.</summary>
    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";

    /// <summary>The sovereign the key signs for.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>When the key was registered.</summary>
    [JsonPropertyName("registered_at")]
    public string RegisteredAt { get; set; } = "";

    /// <summary>When it was retired; null while it is not. A retired key still verifies the records it signed.</summary>
    [JsonPropertyName("retired_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RetiredAt { get; set; }

    /// <summary>v1.3.0: <c>executor</c>, or <c>observer</c>, which signs observations only.</summary>
    [JsonPropertyName("role")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Role { get; set; }

    /// <summary>v1.3.0: the prefix of the resources the key signs for; null for any resource.</summary>
    [JsonPropertyName("resource_prefix")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourcePrefix { get; set; }

    /// <summary>
    /// v1.5.0: the store position of the registry record that registered the key, for a key read from the store's
    /// registry records (as an audit pack places it). A record verifies only with a key registered before it and not
    /// retired before it (<see cref="OfflineVerifier.KeyPlacementProblem"/>); a key given without a position or time is
    /// not placed. Not part of the NA's answer.
    /// </summary>
    [JsonPropertyName("registered_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? RegisteredSequence { get; set; }

    /// <summary>
    /// v1.5.0: when the key was registered, for a registry record backfilled at an upgrade or carried past retention,
    /// which places the key by time instead of by position.
    /// </summary>
    [JsonPropertyName("registered_at_time")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RegisteredAtTime { get; set; }

    /// <summary>v1.5.0: the store position of the registry record that retired the key; null while it is not.</summary>
    [JsonPropertyName("retired_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? RetiredSequence { get; set; }

    /// <summary>v1.5.0: when the key was retired, for a retirement placed by time.</summary>
    [JsonPropertyName("retired_at_time")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RetiredAtTime { get; set; }
}

/// <summary>Returned by POST /admin/evidence/retention/apply (<see cref="EvidenceStoreClient.ApplyRetention"/>).</summary>
public sealed class RetentionResult
{
    /// <summary>The entries removed; 0 when retention removed nothing.</summary>
    [JsonPropertyName("removed_count")]
    public long RemovedCount { get; set; }

    /// <summary>The checkpoint the NA signed over what it removed; null when it removed nothing.</summary>
    [JsonPropertyName("checkpoint")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public RetentionCheckpoint? Checkpoint { get; set; }

    /// <summary>v1.3.1: why retention stopped short of what was asked, when it did; null otherwise.</summary>
    [JsonPropertyName("held_back")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RetentionHeldBack? HeldBack { get; set; }
}

/// <summary>Why retention stopped short (<see cref="RetentionResult.HeldBack"/>, v1.3.1).</summary>
public sealed class RetentionHeldBack
{
    /// <summary>
    /// <c>unjudged_records</c> (an observation or break-glass record not judged yet), v1.4.0 <c>open_remediations</c>
    /// (a change whose remediation or review is not settled), v1.5.0 <c>not_archived</c> (entries no archive covers
    /// yet) or v1.6.0 <c>usable_grants</c> (a grant whose uses may still be uploaded).
    /// </summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>The NA's explanation, with what to do.</summary>
    [JsonPropertyName("message")]
    public string Message { get; set; } = "";

    /// <summary>The first entry retention kept for <see cref="Reason"/>; null for <c>not_archived</c>.</summary>
    [JsonPropertyName("store_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? StoreSequence { get; set; }

    /// <summary>That entry's kind; null for <c>not_archived</c>.</summary>
    [JsonPropertyName("entry_kind")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EntryKind { get; set; }

    /// <summary>That entry's record or decision ID; null for <c>not_archived</c>.</summary>
    [JsonPropertyName("record_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordId { get; set; }

    /// <summary>For <c>unjudged_records</c>: how many records in the store are not judged yet.</summary>
    [JsonPropertyName("unjudged_records")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? UnjudgedRecords { get; set; }

    /// <summary>For <c>not_archived</c>: the last position an unbroken run of archives covers.</summary>
    [JsonPropertyName("archived_through_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ArchivedThroughSequence { get; set; }
}

/// <summary>
/// The record the NA signs over one retention run (Python <c>RetentionCheckpoint</c>): what it removed, and the head of
/// every resource chain that lost records, so the rest of the store still verifies. It is stored as a
/// <c>retention_checkpoint</c> entry.
/// <para>
/// Serialized as the NA sends it: <see cref="ObservationHeads"/> is left out when absent, as the NA signs it, and
/// <see cref="PreviousCheckpointId"/> is written even when null, so a checkpoint passed back keeps its signed form.
/// </para>
/// </summary>
public sealed class RetentionCheckpoint
{
    /// <summary>The checkpoint's ID (a UUID).</summary>
    [JsonPropertyName("checkpoint_id")]
    public string CheckpointId { get; set; } = "";

    /// <summary>When the NA signed it.</summary>
    [JsonPropertyName("created_at")]
    public string CreatedAt { get; set; } = "";

    /// <summary>Entries recorded before this instant were eligible.</summary>
    [JsonPropertyName("cutoff")]
    public string Cutoff { get; set; } = "";

    /// <summary>Entries 1 to this position are removed.</summary>
    [JsonPropertyName("removed_through_sequence")]
    public long RemovedThroughSequence { get; set; }

    /// <summary>The digest of the last removed entry: what the next stored entry links to.</summary>
    [JsonPropertyName("last_removed_entry_digest")]
    public string LastRemovedEntryDigest { get; set; } = "";

    /// <summary>How many entries this run removed.</summary>
    [JsonPropertyName("removed_count")]
    public long RemovedCount { get; set; }

    /// <summary>The last removed record of every resource that lost records, by resource: where its chain continues.</summary>
    [JsonPropertyName("resource_heads")]
    public Dictionary<string, ResourceHead> ResourceHeads { get; set; } = [];

    /// <summary>The previous checkpoint's ID; null for the first.</summary>
    [JsonPropertyName("previous_checkpoint_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? PreviousCheckpointId { get; set; }

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }

    /// <summary>v1.3.0, left out when absent: the last removed observation position, by resource.</summary>
    [JsonPropertyName("observation_heads")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, long>? ObservationHeads { get; set; }
}

/// <summary>The body of GET /admin/evidence/executor-keys.</summary>
internal sealed class ExecutorKeyList
{
    [JsonPropertyName("executor_keys")]
    public IReadOnlyList<ExecutorKeyRecord> ExecutorKeys { get; set; } = [];
}

// ── Changes outside the governed path (1.9.0) ────────────────────────────────

/// <summary>
/// The values of <see cref="BreakGlassInput.EvaluationFailure"/>: why a controller acted without a decision. Each is
/// an evaluation failure a later attempt can overcome; a refusal is not one.
/// </summary>
public static class EvaluationFailures
{
    /// <summary>The NA could not be reached.</summary>
    public const string NetworkError = "network_error";
    /// <summary>The evaluation timed out.</summary>
    public const string Timeout = "timeout";
    /// <summary>The NA failed (5xx).</summary>
    public const string ServerError = "server_error";
    /// <summary>The NA throttled the evaluation (429).</summary>
    public const string RateLimited = "rate_limited";
}

/// <summary>
/// A change seen at its source, signed by an observer key (Python <c>ObservationRecord</c>, v1.3.0): someone changed a
/// secret in the cloud console, or a reconciliation scan found a resource changed. Built by
/// <see cref="ObservationRecorder"/> and submitted with <see cref="EvidenceStoreClient.SubmitObservation"/>; the NA
/// judges it after the fact. Absent optional fields are left out, never null, as the record is signed.
/// </summary>
public sealed class ObservationRecord
{
    /// <summary>The record's ID; by default derived from the source event (<see cref="ObservationRecorder.ObservationId"/>).</summary>
    [JsonPropertyName("observation_id")]
    public string ObservationId { get; set; } = "";

    /// <summary>The sovereign the observer key is registered for.</summary>
    [JsonPropertyName("observer_sovereign_id")]
    public string ObserverSovereignId { get; set; } = "";

    /// <summary>The resource changed: an identifier, never a value.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>A value of <see cref="ResourceActions"/>.</summary>
    [JsonPropertyName("action")]
    public string Action { get; set; } = "";

    /// <summary>The capability the change exercises, as a governed action would request it.</summary>
    [JsonPropertyName("capability")]
    public string Capability { get; set; } = "";

    /// <summary>When the source says the change happened; null when the record gives a window instead.</summary>
    [JsonPropertyName("changed_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ChangedAt { get; set; }

    /// <summary>The start of the window the change happened in, such as the scan before; set with <see cref="ChangedNotAfter"/>.</summary>
    [JsonPropertyName("changed_not_before")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ChangedNotBefore { get; set; }

    /// <summary>The end of the window the change happened in, such as the scan that found it.</summary>
    [JsonPropertyName("changed_not_after")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ChangedNotAfter { get; set; }

    /// <summary>When the observer saw it.</summary>
    [JsonPropertyName("observed_at")]
    public string ObservedAt { get; set; } = "";

    /// <summary>Who made the change, as the source reported it; not authenticated. A pseudonymous identifier, never a credential.</summary>
    [JsonPropertyName("actor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Actor { get; set; }

    /// <summary>Where it was seen, such as <c>cloud-activity-log</c> or <c>reconciliation</c>.</summary>
    [JsonPropertyName("source")]
    public string Source { get; set; } = "";

    /// <summary>The source's ID of the event; one source event is one observation.</summary>
    [JsonPropertyName("source_event_id")]
    public string SourceEventId { get; set; } = "";

    /// <summary>
    /// The source's version after the change; execution evidence naming the same <c>execution_parameters.version_id</c>
    /// matches it.
    /// </summary>
    [JsonPropertyName("version_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? VersionId { get; set; }

    /// <summary>Identifiers, versions and times (an object); never values.</summary>
    [JsonPropertyName("metadata")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Metadata { get; set; }

    /// <summary>The observer's signature, <c>{"key_id", "sig"}</c>, over the record without it; undefined until signed.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// A change a controller made while it could not obtain a decision, signed by its executor key (Python
/// <c>BreakGlassRecord</c>, v1.3.0), with the caller's justification. Built by
/// <see cref="ExecutionRecorder.SignBreakGlass"/> and submitted with <see cref="EvidenceStoreClient.SubmitBreakGlass"/>;
/// the NA judges it after the fact. Absent optional fields are left out, never null, as the record is signed.
/// </summary>
public sealed class BreakGlassRecord
{
    /// <summary>The record's ID (a UUID).</summary>
    [JsonPropertyName("break_glass_id")]
    public string BreakGlassId { get; set; } = "";

    /// <summary>The sovereign that acted; its executor key signs the record.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>The resource acted on: an identifier, never a value.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>A value of <see cref="ResourceActions"/>.</summary>
    [JsonPropertyName("resource_action")]
    public string ResourceAction { get; set; } = "";

    /// <summary>The capability the evaluation requested.</summary>
    [JsonPropertyName("capability")]
    public string Capability { get; set; } = "";

    /// <summary>The attestation the evaluation named; null when it named none.</summary>
    [JsonPropertyName("attestation_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AttestationId { get; set; }

    /// <summary>The evaluation's request parameters (an object).</summary>
    [JsonPropertyName("request_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement RequestParameters { get; set; }

    /// <summary>The evaluation's attributes (an object).</summary>
    [JsonPropertyName("attributes")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Attributes { get; set; }

    /// <summary>Why the controller acted without a decision: 1 to 1024 characters.</summary>
    [JsonPropertyName("justification")]
    public string Justification { get; set; } = "";

    /// <summary>SHA-256 hex of the canonical JSON of the evaluation request that failed: only its digest is kept.</summary>
    [JsonPropertyName("evaluation_request_digest")]
    public string EvaluationRequestDigest { get; set; } = "";

    /// <summary>A value of <see cref="EvaluationFailures"/>.</summary>
    [JsonPropertyName("evaluation_failure")]
    public string EvaluationFailure { get; set; } = "";

    /// <summary>When it was executed.</summary>
    [JsonPropertyName("executed_at")]
    public string ExecutedAt { get; set; } = "";

    /// <summary>A value of <see cref="ExecutionOutcomes"/>.</summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; set; } = "";

    /// <summary>A short description of the outcome, at most 1024 characters; null for none.</summary>
    [JsonPropertyName("outcome_detail")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OutcomeDetail { get; set; }

    /// <summary>What was used, as metadata (an object); never secret values.</summary>
    [JsonPropertyName("execution_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ExecutionParameters { get; set; }

    /// <summary>The executor's signature, <c>{"key_id", "sig"}</c>, over the record without it; undefined until signed.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// The NA's one verdict on an observation or break-glass record (Python <c>JudgementRecord</c>, v1.3.0): how the change
/// was governed and whether the policies then allowed it. Never an authorisation. Signed by the NA; absent optional
/// fields are left out, as it signs them.
/// </summary>
public sealed class JudgementRecord
{
    /// <summary>The judgement's ID.</summary>
    [JsonPropertyName("judgement_id")]
    public string JudgementId { get; set; } = "";

    /// <summary><c>observation</c> or <c>break_glass</c>.</summary>
    [JsonPropertyName("subject_kind")]
    public string SubjectKind { get; set; } = "";

    /// <summary>The judged record's ID.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>The judged record's payload digest.</summary>
    [JsonPropertyName("subject_digest")]
    public string SubjectDigest { get; set; } = "";

    /// <summary>Where the judged record is stored.</summary>
    [JsonPropertyName("subject_store_sequence")]
    public long SubjectStoreSequence { get; set; }

    /// <summary>The resource changed.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>A value of <see cref="ResourceActions"/>.</summary>
    [JsonPropertyName("action")]
    public string Action { get; set; } = "";

    /// <summary>The capability the change exercised.</summary>
    [JsonPropertyName("capability")]
    public string Capability { get; set; } = "";

    /// <summary>
    /// <c>prior_decision</c> (a decision authorised it), <c>after_the_fact</c> (judged now), or (v1.6.0) <c>grant</c>
    /// (a grant the NA signed in advance).
    /// </summary>
    [JsonPropertyName("governed_by")]
    public string GovernedBy { get; set; } = "";

    /// <summary><c>allow</c>, <c>deny</c>, or <c>indeterminate</c> when the NA cannot tell what applied then.</summary>
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = "";

    /// <summary>Why, when the NA says.</summary>
    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; set; }

    /// <summary>The time the change was judged at: when it happened, or the end of its window.</summary>
    [JsonPropertyName("evaluated_as_of")]
    public string EvaluatedAsOf { get; set; } = "";

    /// <summary>For a window: its start, judged too.</summary>
    [JsonPropertyName("evaluated_from")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EvaluatedFrom { get; set; }

    /// <summary>The policies the verdict rests on, as a decision binds them; undefined when there were none.</summary>
    [JsonPropertyName("policy_binding")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement PolicyBinding { get; set; }

    /// <summary>The gates evaluated, as a decision lists them (an array).</summary>
    [JsonPropertyName("gate_results")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement GateResults { get; set; }

    /// <summary>The verdict under the policies active when it was judged; <see cref="FlaggedForReview"/> when it differs.</summary>
    [JsonPropertyName("current_verdict")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CurrentVerdict { get; set; }

    /// <summary>The digest of the policies active when it was judged.</summary>
    [JsonPropertyName("current_policy_set_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CurrentPolicySetDigest { get; set; }

    /// <summary>True when the change needs a person's review.</summary>
    [JsonPropertyName("flagged_for_review")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? FlaggedForReview { get; set; }

    /// <summary>The execution evidence the observation matched.</summary>
    [JsonPropertyName("matched_evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MatchedEvidenceId { get; set; }

    /// <summary>The decision the matched evidence rests on.</summary>
    [JsonPropertyName("matched_decision_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MatchedDecisionId { get; set; }

    /// <summary>Execution evidence that may be the same change, not matched for certain.</summary>
    [JsonPropertyName("possible_match_evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PossibleMatchEvidenceId { get; set; }

    /// <summary>When the NA judged it.</summary>
    [JsonPropertyName("judged_at")]
    public string JudgedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// An authentic record the NA refused after its action happened, kept with the refusal (Python
/// <c>QuarantineRecord</c>, v1.3.0): the action it describes still happened. Signed by the NA; read from an export.
/// </summary>
public sealed class QuarantineRecord
{
    /// <summary>The quarantine entry's ID.</summary>
    [JsonPropertyName("quarantine_id")]
    public string QuarantineId { get; set; } = "";

    /// <summary>
    /// <c>execution</c>, <c>observation</c> or <c>break_glass</c>; v1.4.0 <c>remediation</c>; v1.6.0
    /// <c>grant_execution</c>.
    /// </summary>
    [JsonPropertyName("record_kind")]
    public string RecordKind { get; set; } = "";

    /// <summary>The refused record, as submitted.</summary>
    [JsonPropertyName("record")]
    public JsonElement Record { get; set; }

    /// <summary>SHA-256 hex of the refused record's canonical JSON.</summary>
    [JsonPropertyName("record_digest")]
    public string RecordDigest { get; set; } = "";

    /// <summary>The refusal's code, such as <c>observation_outside_time_bounds</c>.</summary>
    [JsonPropertyName("rejection_code")]
    public string RejectionCode { get; set; } = "";

    /// <summary>The refusal's detail.</summary>
    [JsonPropertyName("detail")]
    public string Detail { get; set; } = "";

    /// <summary>The resource the record names, when it names one.</summary>
    [JsonPropertyName("resource_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceId { get; set; }

    /// <summary>When the NA quarantined it.</summary>
    [JsonPropertyName("quarantined_at")]
    public string QuarantinedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// The signed history of the NA state judgements rest on (Python <c>RegistryRecord</c>, v1.3.0): policy activations,
/// executor and observer keys, and operator-key holders. Signed by the NA; read from an export. Only the fields of
/// its <see cref="Event"/> are set; the others are left out.
/// </summary>
public sealed class RegistryRecord
{
    /// <summary>The record's ID.</summary>
    [JsonPropertyName("registry_record_id")]
    public string RegistryRecordId { get; set; } = "";

    /// <summary>
    /// <c>policy_history_started</c>, <c>policy_activated</c>, <c>policy_deactivated</c>, <c>executor_key_registered</c>,
    /// <c>executor_key_retired</c> or <c>operator_key_holder</c>.
    /// </summary>
    [JsonPropertyName("event")]
    public string Event { get; set; } = "";

    /// <summary>When the change took effect.</summary>
    [JsonPropertyName("effective_at")]
    public string EffectiveAt { get; set; } = "";

    /// <summary>True when the NA recorded it late, from its audit log or its tables.</summary>
    [JsonPropertyName("reconstructed")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Reconstructed { get; set; }

    /// <summary>The policy, for a policy event.</summary>
    [JsonPropertyName("policy_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PolicyId { get; set; }

    /// <summary>The policy's version, for a policy event.</summary>
    [JsonPropertyName("policy_version")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? PolicyVersion { get; set; }

    /// <summary>The policy's digest, for a policy event.</summary>
    [JsonPropertyName("policy_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PolicyDigest { get; set; }

    /// <summary>The key, for a key or holder event.</summary>
    [JsonPropertyName("key_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? KeyId { get; set; }

    /// <summary>The key's public key, for a key or holder event.</summary>
    [JsonPropertyName("public_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PublicKey { get; set; }

    /// <summary>The sovereign an executor or observer key is registered for.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ExecutorSovereignId { get; set; }

    /// <summary><c>executor</c> or <c>observer</c>, for a key event.</summary>
    [JsonPropertyName("key_role")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? KeyRole { get; set; }

    /// <summary>The resource prefix an executor or observer key is limited to.</summary>
    [JsonPropertyName("resource_prefix")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourcePrefix { get; set; }

    /// <summary>The operator key's tier, for a holder event.</summary>
    [JsonPropertyName("operator_tier")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OperatorTier { get; set; }

    /// <summary>Who holds the operator key, for a holder event; the key's own ID until a holder is named.</summary>
    [JsonPropertyName("holder")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Holder { get; set; }

    /// <summary>The operator key that approved a holder change.</summary>
    [JsonPropertyName("approved_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ApprovedBy { get; set; }

    /// <summary>The operator key that made or proposed the change.</summary>
    [JsonPropertyName("recorded_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordedBy { get; set; }

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// The NA's answer to an observation or a break-glass record (<see cref="EvidenceStoreClient.SubmitObservation"/>,
/// <see cref="EvidenceStoreClient.SubmitBreakGlass"/>), and to the other records the record outbox submits.
/// </summary>
public sealed class RecordSubmission
{
    /// <summary>
    /// <c>recorded</c>; <c>duplicate</c> for the same record again, so it is safe to retry; or <c>quarantined</c>: authentic
    /// but outside its time bounds, kept and not judged.
    /// </summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The store's envelope of the record (for <c>quarantined</c>, of the quarantine entry).</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the envelope's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";

    /// <summary>The stored record: the observation or break-glass record, or the quarantine record.</summary>
    [JsonPropertyName("payload")]
    public JsonElement Payload { get; set; }

    /// <summary>
    /// The judgement made at admission (the NA's default); null when judging failed and waits for
    /// <see cref="EvidenceStoreClient.JudgeObservation"/> or <see cref="EvidenceStoreClient.JudgeBreakGlass"/>, or when
    /// the NA does not judge at admission (also for <c>duplicate</c> and <c>quarantined</c>).
    /// </summary>
    [JsonPropertyName("judgement")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public JudgementSubmission? Judgement { get; set; }

    /// <summary>
    /// v1.4.0, for a remediation record the NA recorded: the subject's remediation state, now
    /// <see cref="RemediationStates.Remediated"/>.
    /// </summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RemediationStatus? Remediation { get; set; }

    /// <summary>
    /// v1.6.0, for a grant use the NA has just recorded (<c>recorded</c>): the position it gave the use in its resource's
    /// chain (the use takes none of its own); null for a use without a resource. A <c>duplicate</c> does not send it: its
    /// position is its entry's (<see cref="EvidenceStoreEntry.ResourceSequence"/>).
    /// </summary>
    [JsonPropertyName("resource_sequence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ResourceSequence { get; set; }
}

/// <summary>One observation's answer in a batch (<see cref="EvidenceStoreClient.SubmitObservations"/>).</summary>
public sealed class ObservationBatchResult
{
    /// <summary>The observation's index in the request.</summary>
    [JsonPropertyName("index")]
    public int Index { get; set; }

    /// <summary><c>recorded</c>, <c>duplicate</c>, <c>quarantined</c>, or <c>refused</c> with <see cref="Error"/>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The store's envelope of the record; null when refused.</summary>
    [JsonPropertyName("entry")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EvidenceStoreEntry? Entry { get; set; }

    /// <summary>SHA-256 hex of the envelope's canonical JSON; null when refused.</summary>
    [JsonPropertyName("entry_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EntryDigest { get; set; }

    /// <summary>The stored record; undefined when refused.</summary>
    [JsonPropertyName("payload")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Payload { get; set; }

    /// <summary>The judgement made at admission, as in <see cref="RecordSubmission.Judgement"/>.</summary>
    [JsonPropertyName("judgement")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public JudgementSubmission? Judgement { get; set; }

    /// <summary>Why the NA refused it; null otherwise.</summary>
    [JsonPropertyName("error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RecordRefusal? Error { get; set; }
}

/// <summary>Why the NA refused one record of a batch: the code and message it would answer the record alone with.</summary>
public sealed class RecordRefusal
{
    /// <summary>The refusal's code, such as <c>observation_invalid_signature</c>.</summary>
    [JsonPropertyName("code")]
    public string Code { get; set; } = "";

    /// <summary>The refusal's message.</summary>
    [JsonPropertyName("message")]
    public string Message { get; set; } = "";

    /// <summary>The refusal's details, such as the <c>quarantine_id</c> of a record kept; undefined when there are none.</summary>
    [JsonPropertyName("details")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Details { get; set; }
}

/// <summary>A judgement (<see cref="EvidenceStoreClient.JudgeObservation"/>, <see cref="EvidenceStoreClient.JudgeBreakGlass"/>).</summary>
public sealed class JudgementSubmission
{
    /// <summary><c>judged</c>, made now; or <c>existing</c>, the one made before: a record is judged once.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The store's envelope of the judgement.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the envelope's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";

    /// <summary>The judgement the NA signed.</summary>
    [JsonPropertyName("payload")]
    public JudgementRecord Payload { get; set; } = new();

    /// <summary>
    /// With the NA's remediation records on (protocol 1.4.0): the remediation state the judgement armed, or the
    /// review it opened; null for a judgement that needs neither.
    /// </summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RemediationStatus? Remediation { get; set; }
}

/// <summary>A page of <see cref="EvidenceStoreClient.ResourceChanges"/>.</summary>
public sealed class ResourceChangesParams
{
    /// <summary>1 to 10,000 changes a page; the NA's default is 1000.</summary>
    public int? Limit { get; init; }

    /// <summary>Changes after this store sequence: the previous page's <see cref="ResourceChanges.NextAfterSequence"/>.</summary>
    public long? AfterSequence { get; init; }
}

/// <summary>One page of a resource's changes, oldest first (GET /admin/evidence/changes/&lt;resource_id&gt;).</summary>
public sealed class ResourceChanges
{
    /// <summary>The resource.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>True when the resource has more changes than this page holds.</summary>
    [JsonPropertyName("truncated")]
    public bool Truncated { get; set; }

    /// <summary>The changes, oldest first.</summary>
    [JsonPropertyName("changes")]
    public List<ResourceChange> Changes { get; set; } = [];

    /// <summary>v1.4.0: the next page's <see cref="ResourceChangesParams.AfterSequence"/>; null on the last page.</summary>
    [JsonPropertyName("next_after_sequence")]
    public long? NextAfterSequence { get; set; }
}

/// <summary>
/// One change to a resource, with how it was governed and how it stands (see <em>Changes Outside the Controlled
/// Path</em> in the NA runbooks).
/// </summary>
public sealed class ResourceChange
{
    /// <summary>Where the change is stored.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary><c>execution</c>, <c>observation</c>, <c>break_glass</c> or <c>quarantine</c>; v1.6.0 <c>grant_execution</c>.</summary>
    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "";

    /// <summary>When the NA stored it.</summary>
    [JsonPropertyName("recorded_at")]
    public string RecordedAt { get; set; } = "";

    /// <summary>The record's ID: its evidence, observation, break-glass or quarantine ID.</summary>
    [JsonPropertyName("record_id")]
    public string? RecordId { get; set; }

    /// <summary>A value of <see cref="ResourceActions"/>; null for a quarantine entry.</summary>
    [JsonPropertyName("action")]
    public string? Action { get; set; }

    /// <summary>When the change happened (for a window, its end); for a quarantine entry, when it was quarantined.</summary>
    [JsonPropertyName("at")]
    public string? At { get; set; }

    /// <summary>
    /// <c>prior_decision</c>, <c>after_the_fact</c> or (v1.6.0) <c>grant</c>; null for a change not judged yet and a
    /// quarantine entry.
    /// </summary>
    [JsonPropertyName("governed_by")]
    public string? GovernedBy { get; set; }

    /// <summary>
    /// <c>recorded</c>, <c>matched</c>, <c>judged_allowed</c>, <c>judged_denied</c>, <c>indeterminate</c>,
    /// <c>observed</c> (not judged yet) or <c>quarantined</c>; from v1.4.0, with remediation records on, the change's
    /// remediation state.
    /// </summary>
    [JsonPropertyName("state")]
    public string State { get; set; } = "";

    /// <summary>The judgement's verdict, for a judged change.</summary>
    [JsonPropertyName("verdict")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Verdict { get; set; }

    /// <summary>True when the judgement flagged the change for review.</summary>
    [JsonPropertyName("flagged_for_review")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? FlaggedForReview { get; set; }

    /// <summary>The decision execution evidence rests on.</summary>
    [JsonPropertyName("decision_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DecisionId { get; set; }

    /// <summary>The observation that matched this execution or break-glass record.</summary>
    [JsonPropertyName("observed_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ObservedBy { get; set; }

    /// <summary>Execution evidence that may be the same change as this observation.</summary>
    [JsonPropertyName("possible_match_evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PossibleMatchEvidenceId { get; set; }

    /// <summary>A break-glass record's justification.</summary>
    [JsonPropertyName("justification")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Justification { get; set; }

    /// <summary>A quarantine entry's record kind.</summary>
    [JsonPropertyName("record_kind")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordKind { get; set; }

    /// <summary>A quarantine entry's refusal code.</summary>
    [JsonPropertyName("rejection_code")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RejectionCode { get; set; }

    /// <summary>
    /// With the NA's remediation records on (protocol 1.4.0): the remediation state, for a change a remediation or a
    /// review concerns; null otherwise.
    /// </summary>
    [JsonPropertyName("remediation")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RemediationStatus? Remediation { get; set; }
}

/// <summary>An operator key's holder, as the store records it (<see cref="EvidenceStoreClient.OperatorHolders"/>).</summary>
public sealed class OperatorKeyHolder
{
    /// <summary>The operator key.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>Who holds it; the key's own ID until a holder change names one.</summary>
    [JsonPropertyName("holder")]
    public string Holder { get; set; } = "";

    /// <summary>The key's public key, as recorded.</summary>
    [JsonPropertyName("public_key")]
    public string? PublicKey { get; set; }

    /// <summary>The key's tier, as recorded.</summary>
    [JsonPropertyName("operator_tier")]
    public string? OperatorTier { get; set; }

    /// <summary>When the record took effect.</summary>
    [JsonPropertyName("since")]
    public string Since { get; set; } = "";

    /// <summary>The operator key that approved the holder; null when none did (configured, or the key's own).</summary>
    [JsonPropertyName("approved_by")]
    public string? ApprovedBy { get; set; }

    /// <summary>The registry record that records it.</summary>
    [JsonPropertyName("registry_record_id")]
    public string RegistryRecordId { get; set; } = "";
}

/// <summary>A holder change: proposed (<see cref="EvidenceStoreClient.ProposeHolder"/>) or approved (<see cref="EvidenceStoreClient.ApproveHolder"/>).</summary>
public sealed class HolderChange
{
    /// <summary>The proposal's ID, which <see cref="EvidenceStoreClient.ApproveHolder"/> takes.</summary>
    [JsonPropertyName("proposal_id")]
    public string ProposalId { get; set; } = "";

    /// <summary>The operator key.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>The holder proposed.</summary>
    [JsonPropertyName("holder")]
    public string Holder { get; set; } = "";

    /// <summary>The operator key that proposed it; sent with the proposal.</summary>
    [JsonPropertyName("proposed_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProposedBy { get; set; }

    /// <summary>True once approved and recorded.</summary>
    [JsonPropertyName("approved")]
    public bool Approved { get; set; }

    /// <summary>The operator key that approved it; sent with the approval.</summary>
    [JsonPropertyName("approved_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ApprovedBy { get; set; }

    /// <summary>The registry record that records the new holder; sent with the approval.</summary>
    [JsonPropertyName("registry_record_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RegistryRecordId { get; set; }
}

/// <summary>The body of GET /admin/evidence/operator-holders.</summary>
internal sealed class OperatorHolderList
{
    [JsonPropertyName("holders")]
    public IReadOnlyList<OperatorKeyHolder> Holders { get; set; } = [];
}

/// <summary>The body of POST /evidence/observations/batch.</summary>
internal sealed class ObservationBatch
{
    [JsonPropertyName("results")]
    public IReadOnlyList<ObservationBatchResult> Results { get; set; } = [];
}

/// <summary>
/// The body of POST /evidence/observations/batch as the record outbox reads it: what it leaves out is null, so a result
/// without an index is not taken for the first observation's.
/// </summary>
internal sealed class RecordBatchAnswer
{
    [JsonPropertyName("results")]
    public IReadOnlyList<RecordBatchResult?>? Results { get; set; }
}

/// <summary>One result of a <see cref="RecordBatchAnswer"/>.</summary>
internal sealed class RecordBatchResult
{
    [JsonPropertyName("index")]
    public int? Index { get; set; }

    [JsonPropertyName("status")]
    public string? Status { get; set; }

    [JsonPropertyName("error")]
    public RecordRefusal? Error { get; set; }
}

// ── Remediation and reviews (1.9.0) ───────────────────────────────────────────

/// <summary>
/// One gate's evaluation, as a decision's or judgement's policy binding lists it (<c>gate_evaluations</c>): what
/// <see cref="RemediationRules.Plan"/> reads the failing gates from.
/// </summary>
public sealed class PolicyGateEvaluation
{
    /// <summary>The policy the gate belongs to.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>The policy's version.</summary>
    [JsonPropertyName("policy_version")]
    public int PolicyVersion { get; set; }

    /// <summary>The gate's ID within the policy.</summary>
    [JsonPropertyName("gate_id")]
    public string GateId { get; set; } = "";

    /// <summary>The gate's type.</summary>
    [JsonPropertyName("gate_type")]
    public string GateType { get; set; } = "";

    /// <summary>The gate's position.</summary>
    [JsonPropertyName("order")]
    public int Order { get; set; }

    /// <summary><c>enforce</c> or <c>observe</c>.</summary>
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "";

    /// <summary>True when the gate passed.</summary>
    [JsonPropertyName("passed")]
    public bool Passed { get; set; }

    /// <summary><c>pass</c>, <c>fail</c>, <c>missing_context</c>, <c>invalid_context</c> or <c>gate_error</c>.</summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; set; } = "";
}

/// <summary>What a remediation or review is about (<see cref="RemediationRecord.SubjectKind"/>).</summary>
public static class RemediationSubjectKinds
{
    /// <summary>A judgement of a change outside the governed path.</summary>
    public const string Judgement = "judgement";
    /// <summary>A decision under a policy that requires review.</summary>
    public const string Decision = "decision";
}

/// <summary>The record of the change a remediation acts on (<see cref="RemediationRecord.ChangeKind"/>).</summary>
public static class ChangeKinds
{
    /// <summary>An observation.</summary>
    public const string Observation = "observation";
    /// <summary>A break-glass record.</summary>
    public const string BreakGlass = "break_glass";
    /// <summary>Execution evidence.</summary>
    public const string Execution = "execution";
}

/// <summary>What a controller did about a judged change (<see cref="RemediationRecord.Steps"/>).</summary>
public static class RemediationSteps
{
    /// <summary>A new version issued under a governed decision, then the denied version disabled.</summary>
    public const string RotateForwardThenDisable = "rotate_forward_then_disable";
    /// <summary>The resource disabled (one nothing reads yet).</summary>
    public const string Disable = "disable";
    /// <summary>The resource deleted: a controller may carry out a planned <see cref="Disable"/> so.</summary>
    public const string Delete = "delete";
    /// <summary>Nothing changed: the remediation alerted.</summary>
    public const string None = "none";
}

/// <summary>The outcome of a remediation (<see cref="RemediationRecord.Outcome"/>).</summary>
public static class RemediationOutcomes
{
    /// <summary>The change was cancelled.</summary>
    public const string Cancelled = "cancelled";
    /// <summary>The change stands; its author was told.</summary>
    public const string Alerted = "alerted";
}

/// <summary>What a denied change leads to, as the NA states it (<see cref="RemediationPlan.Mode"/>).</summary>
public static class RemediationModes
{
    /// <summary>The controller cancels the change once the grace has passed.</summary>
    public const string Cancel = "cancel";
    /// <summary>The denial is recorded and its author told; nothing is changed.</summary>
    public const string AlertOnly = "alert_only";
}

/// <summary>Why a <c>cancel</c> fell back to <c>alert_only</c> (<see cref="RemediationPlan.Fallback"/>).</summary>
public static class RemediationFallbacks
{
    /// <summary>The change names no version to rotate past.</summary>
    public const string NotVersioned = "not_versioned";
    /// <summary>The record of the change says the resource cannot be rotated.</summary>
    public const string NotRotatable = "not_rotatable";
    /// <summary>A revocation or deletion: cancelling it would restore something.</summary>
    public const string NotReversible = "not_reversible";
    /// <summary>The judgement was indeterminate, which always alerts.</summary>
    public const string Indeterminate = "indeterminate";
    /// <summary>A decision never executed: there is nothing to cancel.</summary>
    public const string NotExecuted = "not_executed";
}

/// <summary>Where a plan's guidance came from (<see cref="RemediationPlan.Source"/>).</summary>
public static class GuidanceSources
{
    /// <summary>The guidance of an enforce-mode gate that failed.</summary>
    public const string Gate = "gate";
    /// <summary>The <c>"*"</c> guidance of a policy that applied.</summary>
    public const string Policy = "policy";
    /// <summary>The NA's defaults.</summary>
    public const string Default = "default";
}

/// <summary>A second holder's verdict (<see cref="ReviewRecord.Verdict"/>).</summary>
public static class ReviewVerdicts
{
    /// <summary>The change stands.</summary>
    public const string Uphold = "uphold";
    /// <summary>Remediation becomes due.</summary>
    public const string Deny = "deny";
    /// <summary>The change stands until <see cref="ReviewRecord.WaiveUntil"/>.</summary>
    public const string WaiveUntil = "waive_until";
}

/// <summary>Why a review was opened (<see cref="ReviewRecord.OpenedFor"/>).</summary>
public static class ReviewOpenedFor
{
    /// <summary>An operator asked for it.</summary>
    public const string Requested = "requested";
    /// <summary>The judgement was flagged for review.</summary>
    public const string FlaggedForReview = "flagged_for_review";
    /// <summary>The policy requires review of every change it allows.</summary>
    public const string ReviewRequired = "review_required";
}

/// <summary>
/// The states of a change in the NA's remediation table (<see cref="RemediationRules.NextState"/>). A change enters from its
/// judgement's state (<see cref="JudgedDenied"/>, <see cref="JudgedAllowed"/>, <see cref="Indeterminate"/>,
/// <see cref="Matched"/>), or <see cref="Recorded"/> for a governed change under a policy that requires review. A
/// pending review is not a state but a flag beside it: it stops no clock.
/// </summary>
public static class RemediationStates
{
    /// <summary>Judged DENY: armed at once.</summary>
    public const string JudgedDenied = "judged_denied";
    /// <summary>Judged ALLOW after the fact.</summary>
    public const string JudgedAllowed = "judged_allowed";
    /// <summary>Judged INDETERMINATE: armed at once, and it always alerts.</summary>
    public const string Indeterminate = "indeterminate";
    /// <summary>Matched to a governed decision's execution (or, from 1.6.0, a grant use).</summary>
    public const string Matched = "matched";
    /// <summary>A governed change under a policy that requires review.</summary>
    public const string Recorded = "recorded";
    /// <summary>A remediation is due by <c>remediation_due_at</c>.</summary>
    public const string RemediationDue = "remediation_due";
    /// <summary>The remediation is past its due time.</summary>
    public const string Overdue = "overdue";
    /// <summary>The remediation is recorded.</summary>
    public const string Remediated = "remediated";
    /// <summary>A review upheld the change.</summary>
    public const string Upheld = "upheld";
    /// <summary>A review waived the remediation until a time.</summary>
    public const string Waived = "waived";
    /// <summary>A review denied the change: passed through at once, on the way to <see cref="RemediationDue"/>.</summary>
    public const string ReviewDenied = "review_denied";

    /// <summary>An allowed change a remediation state concerns: under review, or with a lifetime running.</summary>
    public static IReadOnlyList<string> Standing { get; } = [JudgedAllowed, Matched, Recorded];

    /// <summary>The states in which something is still to happen.</summary>
    public static IReadOnlyList<string> Open { get; } = [RemediationDue, Overdue, Waived];

    /// <summary>
    /// The states the NA keeps for a change: every state but the three a change leaves at once (<see cref="JudgedDenied"/>
    /// and <see cref="Indeterminate"/> are armed, <see cref="ReviewDenied"/> passed through).
    /// </summary>
    public static IReadOnlyList<string> Kept { get; } = [JudgedAllowed, Matched, Recorded, RemediationDue, Overdue, Remediated, Upheld, Waived];
}

/// <summary>What moves a change from one state to the next (<see cref="RemediationRules.NextState"/>).</summary>
public static class RemediationEvents
{
    /// <summary>A denied or indeterminate change, or a review's denial, makes remediation due.</summary>
    public const string Arm = "arm";
    /// <summary>A review is opened: the flag is set, the state stays.</summary>
    public const string OpenReview = "open_review";
    /// <summary>The due time passed.</summary>
    public const string DuePassed = "due_passed";
    /// <summary>A remediation record was stored.</summary>
    public const string RecordRemediation = "record_remediation";
    /// <summary>The pending review upheld the change.</summary>
    public const string Uphold = "uphold";
    /// <summary>The pending review denied it.</summary>
    public const string Deny = "deny";
    /// <summary>The pending review waived it until a time.</summary>
    public const string Waive = "waive";
    /// <summary>The waiver ended.</summary>
    public const string WaiverExpired = "waiver_expired";
    /// <summary>An emergency change's lifetime ended.</summary>
    public const string LifetimeEnded = "lifetime_ended";
}

/// <summary>
/// What a controller did about a judged change (Python <c>RemediationRecord</c>, v1.4.0), signed by the executor key
/// that carried it out (<see cref="ExecutionRecorder.SignRemediation"/>). Every field but the signature is signed;
/// absent optional fields are left out, never null.
/// </summary>
public sealed class RemediationRecord
{
    /// <summary>The record's ID (a UUID).</summary>
    [JsonPropertyName("remediation_id")]
    public string RemediationId { get; set; } = "";

    /// <summary>The sovereign that acted; its executor key signs the record.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>A value of <see cref="RemediationSubjectKinds"/>.</summary>
    [JsonPropertyName("subject_kind")]
    public string SubjectKind { get; set; } = "";

    /// <summary>The judgement (or decision) that made the remediation due.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>A value of <see cref="ChangeKinds"/>.</summary>
    [JsonPropertyName("change_kind")]
    public string ChangeKind { get; set; } = "";

    /// <summary>The record of the change: the observation, break-glass record or execution evidence.</summary>
    [JsonPropertyName("change_id")]
    public string ChangeId { get; set; } = "";

    /// <summary>The resource: an identifier, never a value.</summary>
    [JsonPropertyName("resource_id")]
    public string ResourceId { get; set; } = "";

    /// <summary>A value of <see cref="RemediationOutcomes"/>: <c>alerted</c> exactly when <see cref="Steps"/> is <c>none</c>.</summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; set; } = "";

    /// <summary>A value of <see cref="RemediationSteps"/>.</summary>
    [JsonPropertyName("steps")]
    public string Steps { get; set; } = "";

    /// <summary>For a forward rotation: its execution evidence, stored first.</summary>
    [JsonPropertyName("rotation_evidence_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RotationEvidenceId { get; set; }

    /// <summary>For a forward rotation: the version it issued.</summary>
    [JsonPropertyName("version_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? VersionId { get; set; }

    /// <summary>The version disabled or deleted (never with steps <c>none</c>).</summary>
    [JsonPropertyName("disabled_version_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DisabledVersionId { get; set; }

    /// <summary>When it was done.</summary>
    [JsonPropertyName("remediated_at")]
    public string RemediatedAt { get; set; } = "";

    /// <summary>Up to 1024 characters; no secret material.</summary>
    [JsonPropertyName("detail")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; set; }

    /// <summary>The executor's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// An operator's signed admin request, kept whole in a review (Python <c>AdminApproval</c>, v1.4.0; signature version
/// 2): the fields of the payload the operator signed, the signature it sent, and the operator's public key as the NA
/// held it. The timestamp is kept as sent, since the signature covers its exact text.
/// </summary>
public sealed class AdminApproval
{
    /// <summary>The operator key.</summary>
    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    /// <summary>The operator key's public key, base64.</summary>
    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";

    /// <summary>The request's method.</summary>
    [JsonPropertyName("method")]
    public string Method { get; set; } = "";

    /// <summary>The request's path.</summary>
    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    /// <summary>The request's query parameters.</summary>
    [JsonPropertyName("query")]
    public IDictionary<string, IList<string>> Query { get; set; } = new Dictionary<string, IList<string>>();

    /// <summary>The NA's public key: the request's audience.</summary>
    [JsonPropertyName("audience")]
    public string Audience { get; set; } = "";

    /// <summary>The request's body (an object), as signed.</summary>
    [JsonPropertyName("body")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Body { get; set; }

    /// <summary>The timestamp the operator signed, as sent.</summary>
    [JsonPropertyName("timestamp")]
    public string Timestamp { get; set; } = "";

    /// <summary>The nonce the operator signed.</summary>
    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = "";

    /// <summary>The operator's signature over the request (<c>X-Admin-Signature</c>).</summary>
    [JsonPropertyName("admin_signature")]
    public string AdminSignature { get; set; } = "";
}

/// <summary>
/// A second holder's verdict on a judged change or a decision (Python <c>ReviewRecord</c>, v1.4.0), signed by the NA,
/// with the operators' signed requests embedded so the approval verifies offline
/// (<see cref="RemediationRules.ReviewApprovalProblem"/>). Absent optional fields are left out, never null.
/// </summary>
public sealed class ReviewRecord
{
    /// <summary>The review's ID.</summary>
    [JsonPropertyName("review_id")]
    public string ReviewId { get; set; } = "";

    /// <summary>A value of <see cref="RemediationSubjectKinds"/>.</summary>
    [JsonPropertyName("subject_kind")]
    public string SubjectKind { get; set; } = "";

    /// <summary>The judgement or decision reviewed.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>SHA-256 hex of the subject entry's stored payload.</summary>
    [JsonPropertyName("subject_digest")]
    public string SubjectDigest { get; set; } = "";

    /// <summary>The resource, when the subject names one.</summary>
    [JsonPropertyName("resource_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceId { get; set; }

    /// <summary>The capability, when the subject names one.</summary>
    [JsonPropertyName("capability")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Capability { get; set; }

    /// <summary>A value of <see cref="ReviewOpenedFor"/>.</summary>
    [JsonPropertyName("opened_for")]
    public string OpenedFor { get; set; } = "";

    /// <summary>For a requested review: the requester's operator key.</summary>
    [JsonPropertyName("requested_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RequestedBy { get; set; }

    /// <summary>For a requested review: the requester's holder.</summary>
    [JsonPropertyName("requester_holder")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RequesterHolder { get; set; }

    /// <summary>For a requested review: why it was asked for.</summary>
    [JsonPropertyName("justification")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Justification { get; set; }

    /// <summary>For a requested review: the requester's signed request.</summary>
    [JsonPropertyName("request_approval")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AdminApproval? RequestApproval { get; set; }

    /// <summary>When the review was opened.</summary>
    [JsonPropertyName("requested_at")]
    public string RequestedAt { get; set; } = "";

    /// <summary>The change's actor as the source reported it (not authenticated).</summary>
    [JsonPropertyName("actor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Actor { get; set; }

    /// <summary>The holder the NA mapped the actor to.</summary>
    [JsonPropertyName("actor_holder")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ActorHolder { get; set; }

    /// <summary>A value of <see cref="ReviewVerdicts"/>.</summary>
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = "";

    /// <summary>Present exactly for a waiver: after <see cref="DecidedAt"/>, at most 90 days later.</summary>
    [JsonPropertyName("waive_until")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WaiveUntil { get; set; }

    /// <summary>The decider's note.</summary>
    [JsonPropertyName("note")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; set; }

    /// <summary>The decider's operator key.</summary>
    [JsonPropertyName("decided_by")]
    public string DecidedBy { get; set; } = "";

    /// <summary>The decider's holder.</summary>
    [JsonPropertyName("decider_holder")]
    public string DeciderHolder { get; set; } = "";

    /// <summary>The decider's signed request.</summary>
    [JsonPropertyName("approval")]
    public AdminApproval Approval { get; set; } = new();

    /// <summary>When it was decided.</summary>
    [JsonPropertyName("decided_at")]
    public string DecidedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>A review as the NA summarises it: in a remediation state while it is pending, and in a subject's detail.</summary>
public sealed class ReviewSummary
{
    /// <summary>The review's ID.</summary>
    [JsonPropertyName("review_id")]
    public string ReviewId { get; set; } = "";

    /// <summary>The judgement or decision reviewed.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>A value of <see cref="ReviewOpenedFor"/>.</summary>
    [JsonPropertyName("opened_for")]
    public string OpenedFor { get; set; } = "";

    /// <summary>For a requested review: the requester's operator key.</summary>
    [JsonPropertyName("requested_by")]
    public string? RequestedBy { get; set; }

    /// <summary>For a requested review: the requester's holder.</summary>
    [JsonPropertyName("requester_holder")]
    public string? RequesterHolder { get; set; }

    /// <summary>For a requested review: why it was asked for.</summary>
    [JsonPropertyName("justification")]
    public string? Justification { get; set; }

    /// <summary>When the review was opened.</summary>
    [JsonPropertyName("requested_at")]
    public string RequestedAt { get; set; } = "";

    /// <summary>When it was decided; null while pending.</summary>
    [JsonPropertyName("decided_at")]
    public string? DecidedAt { get; set; }

    /// <summary>A value of <see cref="ReviewVerdicts"/>; null while pending.</summary>
    [JsonPropertyName("verdict")]
    public string? Verdict { get; set; }
}

/// <summary>
/// One change's remediation state, as the NA's routes return it (1.9.0; protocol 1.4.0): its identity, the plan, the
/// due times and the links. Times are UTC with six digits of microseconds and <c>+00:00</c>.
/// </summary>
public class RemediationStatus
{
    /// <summary>A value of <see cref="RemediationSubjectKinds"/>.</summary>
    [JsonPropertyName("subject_kind")]
    public string SubjectKind { get; set; } = "";

    /// <summary>The judgement (or decision) the state is about.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>A value of <see cref="ChangeKinds"/>; <c>execution</c> for a decision.</summary>
    [JsonPropertyName("change_kind")]
    public string? ChangeKind { get; set; }

    /// <summary>The record of the change; null for a decision before its execution evidence is known.</summary>
    [JsonPropertyName("change_id")]
    public string? ChangeId { get; set; }

    /// <summary>The version the change made, as recorded when the state was armed.</summary>
    [JsonPropertyName("change_version_id")]
    public string? ChangeVersionId { get; set; }

    /// <summary>The resource.</summary>
    [JsonPropertyName("resource_id")]
    public string? ResourceId { get; set; }

    /// <summary>The capability.</summary>
    [JsonPropertyName("capability")]
    public string? Capability { get; set; }

    /// <summary>
    /// The change's actor: the observed actor as the source reported it (not proof of who acted), or, for a decision,
    /// the operator key that asked for it.
    /// </summary>
    [JsonPropertyName("actor")]
    public string? Actor { get; set; }

    /// <summary>The actor's holder: mapped when a review is decided, or the requesting key's holder for a decision.</summary>
    [JsonPropertyName("actor_holder")]
    public string? ActorHolder { get; set; }

    /// <summary>The judgement's verdict.</summary>
    [JsonPropertyName("verdict")]
    public string? Verdict { get; set; }

    /// <summary>A value of <see cref="RemediationStates"/>.</summary>
    [JsonPropertyName("state")]
    public string State { get; set; } = "";

    /// <summary>True while a review is pending: a flag beside the state, which stops no clock.</summary>
    [JsonPropertyName("review_pending")]
    public bool ReviewPending { get; set; }

    /// <summary>A value of <see cref="RemediationModes"/>.</summary>
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "";

    /// <summary>A value of <see cref="RemediationSteps"/> but <c>delete</c>.</summary>
    [JsonPropertyName("steps")]
    public string Steps { get; set; } = "";

    /// <summary>A value of <see cref="RemediationFallbacks"/>, when a <c>cancel</c> fell back to an alert.</summary>
    [JsonPropertyName("fallback")]
    public string? Fallback { get; set; }

    /// <summary>How long after the judgement the remediation is due, in seconds.</summary>
    [JsonPropertyName("grace_seconds")]
    public int GraceSeconds { get; set; }

    /// <summary>A value of <see cref="GuidanceSources"/>.</summary>
    [JsonPropertyName("guidance_source")]
    public string GuidanceSource { get; set; } = "";

    /// <summary>When the remediation is due; null while the change stands.</summary>
    [JsonPropertyName("remediation_due_at")]
    public string? RemediationDueAt { get; set; }

    /// <summary>When an emergency change's lifetime ends.</summary>
    [JsonPropertyName("lifetime_ends_at")]
    public string? LifetimeEndsAt { get; set; }

    /// <summary>When a waiver ends.</summary>
    [JsonPropertyName("waived_until")]
    public string? WaivedUntil { get; set; }

    /// <summary>The latest review.</summary>
    [JsonPropertyName("review_id")]
    public string? ReviewId { get; set; }

    /// <summary>The remediation record.</summary>
    [JsonPropertyName("remediation_id")]
    public string? RemediationId { get; set; }

    /// <summary>The first notice recorded (<see cref="EvidenceStoreClient.MarkNotified"/>).</summary>
    [JsonPropertyName("notified_at")]
    public string? NotifiedAt { get; set; }

    /// <summary>The operator key that recorded the first notice.</summary>
    [JsonPropertyName("notified_by")]
    public string? NotifiedBy { get; set; }

    /// <summary>When the remediation became overdue.</summary>
    [JsonPropertyName("overdue_since")]
    public string? OverdueSince { get; set; }

    /// <summary>When the state was created.</summary>
    [JsonPropertyName("created_at")]
    public string CreatedAt { get; set; } = "";

    /// <summary>When the state last changed.</summary>
    [JsonPropertyName("updated_at")]
    public string UpdatedAt { get; set; } = "";

    /// <summary>With <see cref="ReviewPending"/>: the pending review's summary.</summary>
    [JsonPropertyName("review")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ReviewSummary? Review { get; set; }
}

/// <summary>A store entry as the NA returns it with its payload.</summary>
/// <typeparam name="TPayload">The payload's type: <see cref="JsonElement"/> for any kind, or the record's model.</typeparam>
public sealed class StoredRecord<TPayload>
{
    /// <summary>The store's envelope of the record.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>The entry's digest.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";

    /// <summary>The record, as stored.</summary>
    [JsonPropertyName("payload")]
    public TPayload Payload { get; set; } = default!;
}

/// <summary>One page of the due queue (<see cref="EvidenceStoreClient.Remediations"/>).</summary>
public sealed class RemediationQueuePage
{
    /// <summary>The filter asked for; null for the default (due, overdue and waived changes, and those with a pending review).</summary>
    [JsonPropertyName("state")]
    public string? State { get; set; }

    /// <summary>The states on this page.</summary>
    [JsonPropertyName("count")]
    public int Count { get; set; }

    /// <summary>The states, oldest first.</summary>
    [JsonPropertyName("remediations")]
    public IReadOnlyList<RemediationStatus> Remediations { get; set; } = [];

    /// <summary>The next page's <see cref="RemediationQueueParams.After"/>; null on the last page.</summary>
    [JsonPropertyName("next_after")]
    public string? NextAfter { get; set; }
}

/// <summary>Which page of the due queue to read (<see cref="EvidenceStoreClient.Remediations"/>).</summary>
public sealed class RemediationQueueParams
{
    /// <summary>
    /// A state the NA keeps (<see cref="RemediationStates.Kept"/>), or <c>review_pending</c> for every change with a
    /// pending review whatever its state. Null for the default: the due, overdue and waived changes, and those with a
    /// pending review that are not remediated.
    /// </summary>
    public string? State { get; set; }

    /// <summary>States a page, 1 to 500; null for the NA's default (100).</summary>
    public int? Limit { get; set; }

    /// <summary>The previous page's <see cref="RemediationQueuePage.NextAfter"/>.</summary>
    public string? After { get; set; }
}

/// <summary>One subject's remediation state with its newest reviews and stored records (<see cref="EvidenceStoreClient.Remediation"/>).</summary>
public sealed class RemediationDetail : RemediationStatus
{
    /// <summary>Its reviews, oldest first; at most the NA's limit.</summary>
    [JsonPropertyName("reviews")]
    public IReadOnlyList<ReviewSummary> Reviews { get; set; } = [];

    /// <summary>True when the subject has more reviews than <see cref="Reviews"/> holds.</summary>
    [JsonPropertyName("reviews_truncated")]
    public bool ReviewsTruncated { get; set; }

    /// <summary>Its stored remediation and review records, oldest first; at most the NA's limit.</summary>
    [JsonPropertyName("records")]
    public IReadOnlyList<StoredRecord<JsonElement>> Records { get; set; } = [];

    /// <summary>True when the subject has more stored records than <see cref="Records"/> holds.</summary>
    [JsonPropertyName("records_truncated")]
    public bool RecordsTruncated { get; set; }
}

/// <summary>What <see cref="EvidenceStoreClient.RequestReview"/> asks for.</summary>
public sealed class ReviewRequest
{
    /// <summary>A value of <see cref="RemediationSubjectKinds"/>.</summary>
    [JsonPropertyName("subject_kind")]
    public string SubjectKind { get; set; } = "";

    /// <summary>The judgement's (or decision's) ID.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>Why the change should be reviewed: 1 to 1024 characters, embedded in the review as signed.</summary>
    [JsonPropertyName("justification")]
    public string Justification { get; set; } = "";
}

/// <summary>A review: pending, or decided with its stored record (<see cref="EvidenceStoreClient.Review"/>).</summary>
public sealed class ReviewDetail
{
    /// <summary>The review's ID.</summary>
    [JsonPropertyName("review_id")]
    public string ReviewId { get; set; } = "";

    /// <summary>The judgement or decision reviewed.</summary>
    [JsonPropertyName("subject_id")]
    public string SubjectId { get; set; } = "";

    /// <summary>A value of <see cref="ReviewOpenedFor"/>.</summary>
    [JsonPropertyName("opened_for")]
    public string OpenedFor { get; set; } = "";

    /// <summary>For a requested review: the requester's operator key.</summary>
    [JsonPropertyName("requested_by")]
    public string? RequestedBy { get; set; }

    /// <summary>For a requested review: the requester's holder.</summary>
    [JsonPropertyName("requester_holder")]
    public string? RequesterHolder { get; set; }

    /// <summary>For a requested review: why it was asked for.</summary>
    [JsonPropertyName("justification")]
    public string? Justification { get; set; }

    /// <summary>When the review was opened.</summary>
    [JsonPropertyName("requested_at")]
    public string RequestedAt { get; set; } = "";

    /// <summary>When it was decided; null while pending.</summary>
    [JsonPropertyName("decided_at")]
    public string? DecidedAt { get; set; }

    /// <summary>A value of <see cref="ReviewVerdicts"/>; null while pending.</summary>
    [JsonPropertyName("verdict")]
    public string? Verdict { get; set; }

    /// <summary>Once decided: the review record the NA signed and stored; absent while pending.</summary>
    [JsonPropertyName("record")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public StoredRecord<ReviewRecord>? Record { get; set; }
}

/// <summary>What <see cref="EvidenceStoreClient.DecideReview"/> decides.</summary>
public sealed class ReviewDecision
{
    /// <summary>A value of <see cref="ReviewVerdicts"/>.</summary>
    public string Verdict { get; set; } = "";

    /// <summary>For <c>waive_until</c> only: when the waiver ends (after now; within the NA's longest waiver).</summary>
    public DateTimeOffset? WaiveUntil { get; set; }

    /// <summary>A note: 1 to 1024 characters.</summary>
    public string? Note { get; set; }
}

/// <summary>
/// The subject's remediation state once a review is decided, with the review record the NA signed and stored. Read
/// <see cref="Review"/> from this type: through <see cref="RemediationStatus"/> it is the pending review's summary, null
/// here.
/// </summary>
public sealed class ReviewDecided : RemediationStatus
{
    /// <summary>The review record, as stored.</summary>
    [JsonPropertyName("review")]
    public new StoredRecord<ReviewRecord> Review { get; set; } = new();
}

// ── The evidence outbox (1.9.0) ───────────────────────────────────────────────

/// <summary>The states of an outbox entry (<see cref="OutboxEntry.State"/>).</summary>
public static class OutboxStates
{
    /// <summary>To submit: <see cref="EvidenceStoreClient.FlushPending"/> submits it.</summary>
    public const string Pending = "pending";
    /// <summary>Refused for good: kept with the refusal, never dropped and never submitted again.</summary>
    public const string DeadLetter = "dead_letter";
}

/// <summary>Why the NA, or the transport, refused a submission (<see cref="OutboxEntry.LastError"/>).</summary>
public sealed class SubmissionFailure
{
    /// <summary>
    /// The HTTP status; 0 when no answer came (a network error or a timeout), when this SDK could not read the answer, or
    /// when it refused the record.
    /// </summary>
    [JsonPropertyName("status")]
    public int Status { get; init; }

    /// <summary>
    /// The NA's code; <c>network_error</c> when the NA could not be reached, <c>response_body_unreadable</c> when it
    /// answered but this SDK could not read the answer (cut off, stalled, too large or not strict JSON, or a
    /// success that does not say the NA holds the record), <c>local_error</c> for an exception in
    /// this process before any request (<see cref="EvidenceOutbox.LocalError"/>).
    /// </summary>
    [JsonPropertyName("code")]
    public string Code { get; init; } = "";

    /// <summary>The NA's message, or the exception's.</summary>
    [JsonPropertyName("message")]
    public string Message { get; init; } = "";

    /// <summary>The NA's quarantine entry, when it kept the refused record as one (<c>error.details.quarantine_id</c>).</summary>
    [JsonPropertyName("quarantine_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? QuarantineId { get; init; }
}

/// <summary>An entry an outbox stores (<see cref="IOutbox{TEntry}"/>), found by its ID.</summary>
public interface IOutboxEntry
{
    /// <summary>The entry's ID: the ID of the record it holds.</summary>
    string Id { get; }
}

/// <summary>
/// One signed execution record in the evidence outbox (1.9.0), until the NA admits it. The TypeScript and Rust SDKs
/// read and write the same JSON. Entries do not change: the client stores a new one (<c>with</c>) for each attempt.
/// </summary>
public sealed record OutboxEntry : IOutboxEntry
{
    /// <summary>The record's <see cref="ExecutionEvidence.EvidenceId"/>.</summary>
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    /// <summary>The signed record, exactly as it will be submitted.</summary>
    [JsonPropertyName("evidence")]
    public ExecutionEvidence Evidence { get; init; } = new();

    /// <summary>A value of <see cref="OutboxStates"/>.</summary>
    [JsonPropertyName("state")]
    public string State { get; init; } = OutboxStates.Pending;

    /// <summary>Submissions attempted so far.</summary>
    [JsonPropertyName("attempts")]
    public int Attempts { get; init; }

    /// <summary>When the record was handed to the outbox, ISO 8601.</summary>
    [JsonPropertyName("queued_at")]
    public string QueuedAt { get; init; } = "";

    /// <summary>The earliest time a flush retries it, ISO 8601; null while no attempt has failed.</summary>
    [JsonPropertyName("next_attempt_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? NextAttemptAt { get; init; }

    /// <summary>Why the last attempt failed; null while none has.</summary>
    [JsonPropertyName("last_error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public SubmissionFailure? LastError { get; init; }
}

/// <summary>
/// Durable storage for outbox entries (1.9.0), such as a database table or a Cosmos DB container when the
/// <see cref="FileOutbox"/> does not fit. Each method is durable once its task completes, <see cref="List"/> returns
/// the entries in the order they were added, and one store serves one process at a time. The entries hold signed
/// metadata only, never secret values, but the store must be private.
/// </summary>
/// <typeparam name="TEntry">The entries stored.</typeparam>
public interface IOutbox<TEntry> where TEntry : class, IOutboxEntry
{
    /// <summary>Stores a new entry; refuses an <see cref="IOutboxEntry.Id"/> already stored.</summary>
    Task Add(TEntry entry, CancellationToken ct = default);

    /// <summary>Replaces the stored entry with the same ID; does nothing when it is gone.</summary>
    Task Update(TEntry entry, CancellationToken ct = default);

    /// <summary>Removes an entry; does nothing when it is gone.</summary>
    Task Remove(string id, CancellationToken ct = default);

    /// <summary>Every entry, in the order added.</summary>
    Task<IReadOnlyList<TEntry>> List(CancellationToken ct = default);
}

/// <summary>
/// What became of a record handed to the outbox (<see cref="EvidenceStoreClient.Enqueue"/>): the NA's acknowledgement
/// when it admitted the record, otherwise the entry holding it (<see cref="OutboxStates.Pending"/> or
/// <see cref="OutboxStates.DeadLetter"/>).
/// </summary>
public sealed class Delivery
{
    /// <summary>The NA's acknowledgement; null when it did not admit the record.</summary>
    public EvidenceSubmission? Submission { get; init; }

    /// <summary>The entry holding the record; null when the NA admitted it.</summary>
    public OutboxEntry? Queued { get; init; }
}

/// <summary>What one <see cref="EvidenceStoreClient.FlushPending"/> run did.</summary>
public sealed class FlushResult
{
    /// <summary>Entries the NA admitted (or already held), now removed from the outbox.</summary>
    public IReadOnlyList<OutboxEntry> Admitted { get; init; } = [];

    /// <summary>Entries still pending, in order: not yet due, behind a pending record, or failed again.</summary>
    public IReadOnlyList<OutboxEntry> Pending { get; init; } = [];

    /// <summary>Entries this run moved to the dead letters.</summary>
    public IReadOnlyList<OutboxEntry> DeadLettered { get; init; } = [];
}

/// <summary>Options of <see cref="EvidenceStoreClient.FlushPending"/> and <see cref="EvidenceStoreClient.FlushRecords"/>.</summary>
public sealed class FlushOptions
{
    /// <summary>Also retries entries whose backoff has not run out, such as right after the NA is back.</summary>
    public bool IgnoreBackoff { get; init; }
}

// ── The record outbox (1.9.0) ─────────────────────────────────────────────────

/// <summary>The kinds of record the record outbox keeps (<see cref="RecordOutboxEntry.Kind"/>), each an entry kind.</summary>
public static class RecordOutboxKinds
{
    /// <summary>An observation (<see cref="ObservationRecord"/>).</summary>
    public const string Observation = "observation";
    /// <summary>A break-glass record (<see cref="BreakGlassRecord"/>).</summary>
    public const string BreakGlass = "break_glass";
    /// <summary>A remediation record (<see cref="RemediationRecord"/>).</summary>
    public const string Remediation = "remediation";
    /// <summary>A grant use (<see cref="GrantExecutionEvidence"/>, 1.9.0).</summary>
    public const string GrantExecution = "grant_execution";
}

/// <summary>
/// One signed record in the record outbox (1.9.0), until the NA admits it: an observation, a break-glass record or a
/// remediation record, or a grant use. The TypeScript and Rust SDKs read and write the same JSON.
/// Entries do not change: the client stores a new one (<c>with</c>) for each attempt.
/// </summary>
public sealed record RecordOutboxEntry : IOutboxEntry
{
    /// <summary>The record's ID: its <c>observation_id</c>, <c>break_glass_id</c>, <c>remediation_id</c> or <c>use_id</c>.</summary>
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    /// <summary>A value of <see cref="RecordOutboxKinds"/>.</summary>
    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "";

    /// <summary>
    /// The signed record, exactly as it will be submitted: kept as JSON, so a record another SDK wrote keeps the form
    /// it was signed over. Read an observation or a break-glass record with <c>Record.Deserialize&lt;ObservationRecord&gt;()</c>.
    /// </summary>
    [JsonPropertyName("record")]
    public JsonElement Record { get; init; }

    /// <summary>A value of <see cref="OutboxStates"/>.</summary>
    [JsonPropertyName("state")]
    public string State { get; init; } = OutboxStates.Pending;

    /// <summary>Submissions attempted so far.</summary>
    [JsonPropertyName("attempts")]
    public int Attempts { get; init; }

    /// <summary>When the record was handed to the outbox, ISO 8601.</summary>
    [JsonPropertyName("queued_at")]
    public string QueuedAt { get; init; } = "";

    /// <summary>The earliest time a flush retries it, ISO 8601; null while no attempt has failed.</summary>
    [JsonPropertyName("next_attempt_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public string? NextAttemptAt { get; init; }

    /// <summary>Why the last attempt failed; null while none has.</summary>
    [JsonPropertyName("last_error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public SubmissionFailure? LastError { get; init; }
}

/// <summary>
/// What became of a record handed to the record outbox (<see cref="EvidenceStoreClient.EnqueueRecord(ObservationRecord, CancellationToken)"/>):
/// the NA's acknowledgement when it admitted the record, otherwise the entry holding it
/// (<see cref="OutboxStates.Pending"/> or <see cref="OutboxStates.DeadLetter"/>).
/// </summary>
public sealed class RecordDelivery
{
    /// <summary>The NA's acknowledgement; null when it did not admit the record.</summary>
    public RecordSubmission? Submission { get; init; }

    /// <summary>The entry holding the record; null when the NA admitted it.</summary>
    public RecordOutboxEntry? Queued { get; init; }
}

/// <summary>What one <see cref="EvidenceStoreClient.FlushRecords"/> run did.</summary>
public sealed class RecordFlushResult
{
    /// <summary>Entries the NA admitted (or already held), now removed from the record outbox.</summary>
    public IReadOnlyList<RecordOutboxEntry> Admitted { get; init; } = [];

    /// <summary>Of those, the ones the NA kept as quarantine entries, such as an observation outside its time bounds.</summary>
    public IReadOnlyList<RecordOutboxEntry> Quarantined { get; init; } = [];

    /// <summary>Entries still pending: not yet due, after the run stopped, left unanswered in a batch's answer, or failed again.</summary>
    public IReadOnlyList<RecordOutboxEntry> Pending { get; init; } = [];

    /// <summary>Entries this run moved to the dead letters.</summary>
    public IReadOnlyList<RecordOutboxEntry> DeadLettered { get; init; } = [];
}

// ── Reconciliation (1.9.0) ────────────────────────────────────────────────────

/// <summary>One resource as seen in the cloud, such as a Key Vault secret or an application's credential.</summary>
public sealed class ObservedResource
{
    /// <summary>The resource's ID, as its records name it.</summary>
    public string ResourceId { get; init; } = "";

    /// <summary>False when the resource was looked up and is gone.</summary>
    public bool Exists { get; init; }

    /// <summary>The version seen in the cloud, compared with the recorded version (<see cref="ReconcileOptions.VersionKey"/>).</summary>
    public string? Version { get; init; }

    /// <summary>Anything the controller wants back with the finding; never secret values.</summary>
    public IReadOnlyDictionary<string, object?>? Metadata { get; init; }
}

/// <summary>The values of <see cref="ReconciliationFinding.Status"/>.</summary>
public static class ReconciliationStatuses
{
    /// <summary>Exists in the cloud with no successful governed change.</summary>
    public const string Unmanaged = "unmanaged";
    /// <summary>The cloud version differs from the last governed change.</summary>
    public const string Drifted = "drifted";
    /// <summary>Still present after a governed revoke or delete.</summary>
    public const string PresentAfterRevoke = "present_after_revoke";
    /// <summary>Governed as live, but not found in the cloud.</summary>
    public const string Missing = "missing";
    /// <summary>The cloud agrees with the governed history.</summary>
    public const string InSync = "in_sync";
}

/// <summary>One resource compared with its governed history (<see cref="Governance.ReconcileResources"/>).</summary>
public sealed class ReconciliationFinding
{
    /// <summary>The resource.</summary>
    public string ResourceId { get; init; } = "";

    /// <summary>A value of <see cref="ReconciliationStatuses"/>.</summary>
    public string Status { get; init; } = "";

    /// <summary>The resource as observed; null when the inventory does not list it.</summary>
    public ObservedResource? Observed { get; init; }

    /// <summary>The resource's governed state; null when it has none.</summary>
    public ResourceState? Recorded { get; init; }

    /// <summary>What differs, or why it agrees.</summary>
    public string Detail { get; init; } = "";
}

/// <summary>Options of <see cref="Governance.ReconcileResources"/>.</summary>
public sealed class ReconcileOptions
{
    /// <summary>The execution parameter holding the version the controller recorded. Default <c>secret_version</c>.</summary>
    public string VersionKey { get; init; } = "secret_version";

    /// <summary>
    /// The inventory lists every governed resource in scope, so a resource governed as live and absent from it is
    /// <see cref="ReconciliationStatuses.Missing"/>.
    /// </summary>
    public bool CompleteInventory { get; init; }

    /// <summary>With <see cref="CompleteInventory"/>: only resources whose ID starts with this, such as <c>kv:vault/</c>.</summary>
    public string? ScopePrefix { get; init; }
}

internal static class ModelHelpers
{
    /// <summary>The first entry of a signatures array, or an undefined element.</summary>
    public static JsonElement FirstSignature(JsonElement signatures) =>
        signatures.ValueKind == JsonValueKind.Array && signatures.GetArrayLength() > 0
            ? signatures[0].Clone()
            : default;
}

// ── Pre-issued grants (Genesis Mesh 1.6.0; 1.9.0 in this SDK) ──────────────────

/// <summary>The limits every implementation applies to pre-issued grants (Python <c>genesis_mesh.models.grants</c>).</summary>
public static class GrantLimits
{
    /// <summary>The longest a grant may be valid, whatever the NA's configuration.</summary>
    public const int MaxValiditySeconds = 86_400;

    /// <summary>The largest budget a grant may carry.</summary>
    public const int MaxUses = 10_000;

    /// <summary>The most uses one time token may anchor.</summary>
    public const int MaxUsesPerTimeToken = 1_000;

    /// <summary>How far a use may be dated after the time its entry is recorded (fixed, so every verifier applies one rule).</summary>
    public const int ClockSkewSeconds = 300;

    /// <summary>The most capabilities one grant may name.</summary>
    public const int MaxCapabilities = 16;

    /// <summary>The most parameters one grant's envelope may name.</summary>
    public const int MaxEnvelopeParameters = 64;

    /// <summary>The most values a <c>one_of</c> or <c>subset_of</c> may list.</summary>
    public const int MaxEnvelopeValues = 256;
}

/// <summary>Why a grant was revoked (<see cref="GrantRevocationRecord.Reason"/>).</summary>
public static class GrantRevocationReasons
{
    /// <summary>An operator revoked it.</summary>
    public const string Operator = "operator";

    /// <summary>Its attestation basis was revoked.</summary>
    public const string AttestationRevoked = "attestation_revoked";

    /// <summary>A policy it was checked against was deactivated.</summary>
    public const string PolicyDeactivated = "policy_deactivated";

    /// <summary>A policy that applies to it was activated.</summary>
    public const string PolicyActivated = "policy_activated";

    /// <summary>Its bearer key was retired.</summary>
    public const string BearerKeyRetired = "bearer_key_retired";

    /// <summary>Its agreement basis is no longer signed by trusted parties.</summary>
    public const string AgreementUntrusted = "agreement_untrusted";
}

/// <summary>What a grant use did (<see cref="GrantExecutionEvidence.Outcome"/>).</summary>
public static class GrantUseOutcomes
{
    /// <summary>The action succeeded.</summary>
    public const string Success = "success";

    /// <summary>The action failed.</summary>
    public const string Failure = "failure";

    /// <summary>Part of the action succeeded.</summary>
    public const string Partial = "partial";
}

/// <summary>
/// Why the NA refuses a grant use at admission, in the order it checks; every verifier names the same. The chain's
/// checks come before the checks of the use against its grant, so a quarantined use takes its place in the chain when it
/// continues it.
/// </summary>
public static class GrantUseRejectionCodes
{
    /// <summary>Every code, in the order the NA checks.</summary>
    public static IReadOnlyList<string> All { get; } =
    [
        "grant_use_malformed", "grant_not_found", "grant_use_invalid_signature", "grant_use_secret_material",
        "grant_use_conflict", "grant_use_chain_gap", "grant_use_chain_mismatch", "grant_bearer_mismatch",
        "grant_bearer_key_retired", "grant_use_out_of_scope", "grant_mismatch", "grant_capability_mismatch",
        "grant_envelope_mismatch", "grant_budget_exhausted", "grant_time_token_invalid", "grant_time_token_mismatch",
        "grant_time_token_regressed", "grant_time_token_exhausted", "grant_use_before_time_token", "grant_use_out_of_order",
        "grant_use_outside_validity", "grant_use_in_future", "grant_use_uploaded_late", "grant_revoked",
    ];

    /// <summary>
    /// Refusals of an authentic use the NA keeps as a quarantine entry: the use happened, and no retry overcomes them.
    /// Not a chain gap (the holder uploads the earlier uses first), secret material (never stored) nor a use dated in
    /// the future (retried once the NA's clock reaches it). A quarantined use that continues the chain
    /// (<see cref="GrantRules.ContinuesChain"/>; never a conflict or a chain mismatch) becomes the chain's head: the
    /// holder's later uses are judged on their own.
    /// </summary>
    public static IReadOnlySet<string> Quarantined { get; } = new[]
    {
        "grant_use_conflict", "grant_use_chain_mismatch", "grant_bearer_mismatch", "grant_bearer_key_retired",
        "grant_use_out_of_scope", "grant_mismatch", "grant_capability_mismatch", "grant_envelope_mismatch",
        "grant_budget_exhausted", "grant_time_token_invalid", "grant_time_token_mismatch", "grant_time_token_regressed",
        "grant_time_token_exhausted", "grant_use_before_time_token", "grant_use_out_of_order", "grant_use_outside_validity",
        "grant_use_uploaded_late", "grant_revoked",
    }.ToFrozenSet(StringComparer.Ordinal);
}

/// <summary>
/// A bounded authorisation the NA signs in advance for one bearer key (Python <c>CapabilityGrant</c>, v1.6.0; entry
/// kind <c>grant</c>): the capabilities, a basis, a validity of at most 24 hours, a budget of uses and a closed parameter
/// envelope. Every field but the signature is signed.
/// </summary>
public sealed class CapabilityGrant
{
    /// <summary>The grant's ID.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>The bearer key: the only key whose uses the grant admits.</summary>
    [JsonPropertyName("bearer_key_id")]
    public string BearerKeyId { get; set; } = "";

    /// <summary>The bearer key's public key, base64.</summary>
    [JsonPropertyName("bearer_public_key")]
    public string BearerPublicKey { get; set; } = "";

    /// <summary>The bearer key's sovereign: the executor of every use.</summary>
    [JsonPropertyName("bearer_sovereign_id")]
    public string BearerSovereignId { get; set; } = "";

    /// <summary>The capabilities a use may name: 1 to 16 exact IDs.</summary>
    [JsonPropertyName("capabilities")]
    public List<string> Capabilities { get; set; } = [];

    /// <summary><c>agreement</c> or <c>attestation</c>.</summary>
    [JsonPropertyName("basis_kind")]
    public string BasisKind { get; set; } = "";

    /// <summary>The agreement or attestation the grant rests on.</summary>
    [JsonPropertyName("basis_id")]
    public string BasisId { get; set; } = "";

    /// <summary>SHA-256 of the basis's signed form.</summary>
    [JsonPropertyName("basis_digest")]
    public string BasisDigest { get; set; } = "";

    /// <summary>The requesting sovereign.</summary>
    [JsonPropertyName("requester_sovereign_id")]
    public string RequesterSovereignId { get; set; } = "";

    /// <summary>The providing sovereign.</summary>
    [JsonPropertyName("provider_sovereign_id")]
    public string ProviderSovereignId { get; set; } = "";

    /// <summary>When the grant starts.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>When the grant ends: at most 24 hours after <see cref="ValidFrom"/>.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>The budget: how many uses the NA admits.</summary>
    [JsonPropertyName("max_uses")]
    public int MaxUses { get; set; }

    /// <summary>How many uses one time token may anchor.</summary>
    [JsonPropertyName("max_uses_per_time_token")]
    public int MaxUsesPerTimeToken { get; set; }

    /// <summary>The closed parameter envelope, as received: parameter name to envelope parameter (<see cref="GrantRules.Parameter"/>).</summary>
    [JsonPropertyName("parameter_envelope")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ParameterEnvelope { get; set; }

    /// <summary>The checks of the basis at issue, as gate results.</summary>
    [JsonPropertyName("basis_checks")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement BasisChecks { get; set; }

    /// <summary>The policy versions the grant was checked against, and how each gate was decided over its envelope.</summary>
    [JsonPropertyName("policy_binding")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement PolicyBinding { get; set; }

    /// <summary>When the NA issued it.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the grant without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// A time the NA signed for a grant's holder (Python <c>TimeToken</c>, v1.6.0), bound to the head of its use chain:
/// <see cref="UseSequence"/> uses made, the last one's digest <see cref="UseHeadDigest"/> (left out before the first use).
/// A use is never dated before it, and only so many uses may cite one.
/// </summary>
public sealed class TimeToken
{
    /// <summary>The token's ID.</summary>
    [JsonPropertyName("time_token_id")]
    public string TimeTokenId { get; set; } = "";

    /// <summary>The grant it is for.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>The uses made when it was issued.</summary>
    [JsonPropertyName("use_sequence")]
    public int UseSequence { get; set; }

    /// <summary>The digest of the last of them; absent before the first.</summary>
    [JsonPropertyName("use_head_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UseHeadDigest { get; set; }

    /// <summary>The time the NA signed.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the token without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>A holder's request for a time token, signed by the grant's bearer key (Python <c>TimeTokenRequest</c>, beta).</summary>
public sealed class TimeTokenRequest
{
    /// <summary>The grant.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>The uses the holder has made (0 before the first).</summary>
    [JsonPropertyName("use_sequence")]
    public int UseSequence { get; set; }

    /// <summary>The digest of the last of them; absent for none.</summary>
    [JsonPropertyName("use_head_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UseHeadDigest { get; set; }

    /// <summary>When the holder asked: within 300 seconds of the NA's clock.</summary>
    [JsonPropertyName("requested_at")]
    public string RequestedAt { get; set; } = "";

    /// <summary>The bearer key's signature, <c>{"key_id", "sig"}</c>, over the request without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>
/// One use of a grant (Python <c>GrantExecutionEvidence</c>, v1.6.0; entry kind <c>grant_execution</c>), signed by its
/// bearer key, in a per-grant use chain. The NA assigns it its resource position when it admits it. Absent optional
/// fields are left out, never null.
/// </summary>
public sealed class GrantExecutionEvidence
{
    /// <summary>The use's ID: a UUID in its canonical lowercase form (observations match a use by it).</summary>
    [JsonPropertyName("use_id")]
    public string UseId { get; set; } = "";

    /// <summary>The grant used.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>SHA-256 of the grant's signed form (<see cref="GrantRules.GrantDigest"/>).</summary>
    [JsonPropertyName("grant_digest")]
    public string GrantDigest { get; set; } = "";

    /// <summary>The use's position in the grant's use chain, from 1.</summary>
    [JsonPropertyName("use_sequence")]
    public int UseSequence { get; set; }

    /// <summary>The previous use's digest (<see cref="GrantRules.UseDigest"/>); absent for the first use.</summary>
    [JsonPropertyName("prev_use_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PrevUseDigest { get; set; }

    /// <summary>The executor: the grant's bearer sovereign.</summary>
    [JsonPropertyName("executor_sovereign_id")]
    public string ExecutorSovereignId { get; set; } = "";

    /// <summary>One of the grant's capabilities.</summary>
    [JsonPropertyName("capability")]
    public string Capability { get; set; } = "";

    /// <summary>The request's parameters: inside the grant's envelope.</summary>
    [JsonPropertyName("request_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement RequestParameters { get; set; }

    /// <summary>The resource: an identifier, never a value; absent for none.</summary>
    [JsonPropertyName("resource_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceId { get; set; }

    /// <summary>A value of <see cref="ResourceActions"/>, given with <see cref="ResourceId"/>.</summary>
    [JsonPropertyName("resource_action")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResourceAction { get; set; }

    /// <summary>When the action ran.</summary>
    [JsonPropertyName("executed_at")]
    public string ExecutedAt { get; set; } = "";

    /// <summary>The latest time token the holder saw, exactly as the NA signed it (<see cref="GenesisMesh.TimeToken"/>).</summary>
    [JsonPropertyName("time_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement TimeToken { get; set; }

    /// <summary>A value of <see cref="GrantUseOutcomes"/>.</summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; set; } = "";

    /// <summary>Up to 1024 characters; no secret material.</summary>
    [JsonPropertyName("outcome_detail")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OutcomeDetail { get; set; }

    /// <summary>Metadata of the action: identifiers and versions only.</summary>
    [JsonPropertyName("execution_parameters")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement ExecutionParameters { get; set; }

    /// <summary>The bearer key's signature, <c>{"key_id", "sig"}</c>, over the use without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

/// <summary>The NA's revocation of a grant from <see cref="RevokedAt"/> (Python <c>GrantRevocationRecord</c>, v1.6.0; entry kind <c>grant_revocation</c>).</summary>
public sealed class GrantRevocationRecord
{
    /// <summary>The revocation's ID.</summary>
    [JsonPropertyName("revocation_id")]
    public string RevocationId { get; set; } = "";

    /// <summary>The grant revoked.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>SHA-256 of the grant's signed form.</summary>
    [JsonPropertyName("grant_digest")]
    public string GrantDigest { get; set; } = "";

    /// <summary>A value of <see cref="GrantRevocationReasons"/>.</summary>
    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    /// <summary>Up to 1024 characters.</summary>
    [JsonPropertyName("detail")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; set; }

    /// <summary>The operator key that revoked it, for an operator's revocation.</summary>
    [JsonPropertyName("revoked_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RevokedBy { get; set; }

    /// <summary>From when the grant is revoked.</summary>
    [JsonPropertyName("revoked_at")]
    public string RevokedAt { get; set; } = "";

    /// <summary>The NA's sovereign.</summary>
    [JsonPropertyName("issuer_sovereign_id")]
    public string IssuerSovereignId { get; set; } = "";

    /// <summary>The NA key that signed it.</summary>
    [JsonPropertyName("issued_by")]
    public string IssuedBy { get; set; } = "";

    /// <summary>The NA's signature, <c>{"key_id", "sig"}</c>, over the record without it.</summary>
    [JsonPropertyName("signature")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Signature { get; set; }
}

// ── Pre-issued grants: the NA's calls (1.9.0) ────────────────────────────────

/// <summary>The states of a grant (<see cref="GrantSummary.Status"/>).</summary>
public static class GrantStatuses
{
    /// <summary>Valid now, with uses left.</summary>
    public const string Active = "active";
    /// <summary>Not valid yet.</summary>
    public const string Scheduled = "scheduled";
    /// <summary>Its budget is spent: every use it allows was admitted.</summary>
    public const string Exhausted = "exhausted";
    /// <summary>Past its end.</summary>
    public const string Expired = "expired";
    /// <summary>Revoked: by an operator, or by the NA when what it rests on changed.</summary>
    public const string Revoked = "revoked";
}

/// <summary>A grant the NA issued (<see cref="GrantsClient.IssueGrant"/>): the signed grant, its first time token and its store entry.</summary>
public sealed class IssuedGrant
{
    /// <summary>The grant, signed by the NA.</summary>
    [JsonPropertyName("grant")]
    public CapabilityGrant Grant { get; set; } = new();

    /// <summary>The first time token (<c>use_sequence</c> 0), exactly as the NA signed it: give it to the first use.</summary>
    [JsonPropertyName("time_token")]
    public JsonElement TimeToken { get; set; }

    /// <summary>The grant's store entry.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the entry's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";
}

/// <summary>A grant as the NA lists it (<see cref="GrantsClient.Grants"/>).</summary>
public class GrantSummary
{
    /// <summary>The grant's ID.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>A value of <see cref="GrantStatuses"/>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The executor key that alone can use it.</summary>
    [JsonPropertyName("bearer_key_id")]
    public string BearerKeyId { get; set; } = "";

    /// <summary>The bearer key's sovereign.</summary>
    [JsonPropertyName("bearer_sovereign_id")]
    public string BearerSovereignId { get; set; } = "";

    /// <summary>The capabilities it grants.</summary>
    [JsonPropertyName("capabilities")]
    public List<string> Capabilities { get; set; } = [];

    /// <summary>What it rests on: <c>attestation</c> or <c>agreement</c>.</summary>
    [JsonPropertyName("basis_kind")]
    public string BasisKind { get; set; } = "";

    /// <summary>The attestation's or agreement's ID.</summary>
    [JsonPropertyName("basis_id")]
    public string BasisId { get; set; } = "";

    /// <summary>When it starts.</summary>
    [JsonPropertyName("valid_from")]
    public string ValidFrom { get; set; } = "";

    /// <summary>When it ends.</summary>
    [JsonPropertyName("valid_until")]
    public string ValidUntil { get; set; } = "";

    /// <summary>Its budget.</summary>
    [JsonPropertyName("max_uses")]
    public int MaxUses { get; set; }

    /// <summary>The uses the NA admitted.</summary>
    [JsonPropertyName("uses")]
    public int Uses { get; set; }

    /// <summary>When the NA issued it.</summary>
    [JsonPropertyName("issued_at")]
    public string IssuedAt { get; set; } = "";

    /// <summary>The operator key that asked for it.</summary>
    [JsonPropertyName("issued_by_operator")]
    public string IssuedByOperator { get; set; } = "";

    /// <summary>Its position in the store.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary>When it was revoked; null while it is not.</summary>
    [JsonPropertyName("revoked_at")]
    public string? RevokedAt { get; set; }

    /// <summary>Why it was revoked (a value of <see cref="GrantRevocationReasons"/>); null while it is not.</summary>
    [JsonPropertyName("revocation_reason")]
    public string? RevocationReason { get; set; }
}

/// <summary>One grant (<see cref="GrantsClient.Grant"/>): its summary, the uses left, the signed grant, its policy versions and its revocation.</summary>
public sealed class GrantDetail : GrantSummary
{
    /// <summary>The uses its budget still allows.</summary>
    [JsonPropertyName("remaining_uses")]
    public int RemainingUses { get; set; }

    /// <summary>The positions of its use chain: admitted uses and quarantined uses that continued it.</summary>
    [JsonPropertyName("chain_length")]
    public int ChainLength { get; set; }

    /// <summary>The grant, signed by the NA.</summary>
    [JsonPropertyName("grant")]
    public CapabilityGrant Grant { get; set; } = new();

    /// <summary>The policy versions it is bound to: deactivating one revokes it.</summary>
    [JsonPropertyName("policy_versions")]
    public List<GrantPolicyVersion> PolicyVersions { get; set; } = [];

    /// <summary>Its revocation, signed by the NA; null while it is not revoked, or once retention removed the revocation's entry.</summary>
    [JsonPropertyName("revocation")]
    public GrantRevocationRecord? Revocation { get; set; }
}

/// <summary>A policy version a grant is bound to.</summary>
public sealed class GrantPolicyVersion
{
    /// <summary>The policy.</summary>
    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = "";

    /// <summary>Its version.</summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }
}

/// <summary>A page of grants to read (<see cref="GrantsClient.Grants"/>).</summary>
public sealed class GrantListParams
{
    /// <summary>
    /// <c>active</c> (neither revoked nor ended: also <see cref="GrantStatuses.Scheduled"/> and
    /// <see cref="GrantStatuses.Exhausted"/> grants), <c>expired</c> or <c>revoked</c>; null for every grant.
    /// </summary>
    public string? Status { get; set; }

    /// <summary>Only the grants of this bearer key; null for every key.</summary>
    public string? BearerKeyId { get; set; }

    /// <summary>Grants a page, 1 to 500; null for the NA's default (100).</summary>
    public int? Limit { get; set; }

    /// <summary>The previous page's <see cref="GrantList.NextBefore"/>.</summary>
    public string? Before { get; set; }
}

/// <summary>A page of grants, newest first by <c>issued_at</c>, then <c>grant_id</c>.</summary>
public sealed class GrantList
{
    /// <summary>The grants.</summary>
    [JsonPropertyName("grants")]
    public List<GrantSummary> Grants { get; set; } = [];

    /// <summary>The cursor of the next page (the last grant's ID); null on the last page.</summary>
    [JsonPropertyName("next_before")]
    public string? NextBefore { get; set; }
}

/// <summary>
/// One position of a grant's use chain (<see cref="GrantsClient.GrantUses"/>). Once retention has removed its store
/// entry, the NA no longer sends what the entry held: <see cref="RecordedAt"/>, <see cref="ResourceId"/>,
/// <see cref="ResourceSequence"/> and <see cref="Outcome"/> are null.
/// </summary>
public sealed class GrantUseSummary
{
    /// <summary>The use's ID.</summary>
    [JsonPropertyName("use_id")]
    public string UseId { get; set; } = "";

    /// <summary>Its position in the chain, from 1.</summary>
    [JsonPropertyName("use_sequence")]
    public int UseSequence { get; set; }

    /// <summary><c>admitted</c>, or <c>quarantined</c>: a use the NA refused that continued the chain.</summary>
    [JsonPropertyName("state")]
    public string State { get; set; } = "";

    /// <summary>Why a quarantined use was refused (a value of <see cref="GrantUseRejectionCodes.All"/>); null when admitted.</summary>
    [JsonPropertyName("rejection_code")]
    public string? RejectionCode { get; set; }

    /// <summary>When it ran.</summary>
    [JsonPropertyName("executed_at")]
    public string ExecutedAt { get; set; } = "";

    /// <summary>When the NA stored it; null once retention removed its entry.</summary>
    [JsonPropertyName("recorded_at")]
    public string? RecordedAt { get; set; }

    /// <summary>Its entry's position in the store.</summary>
    [JsonPropertyName("store_sequence")]
    public long StoreSequence { get; set; }

    /// <summary>The resource it changed; null for none.</summary>
    [JsonPropertyName("resource_id")]
    public string? ResourceId { get; set; }

    /// <summary>The position the NA gave it in the resource's chain; null when quarantined or without a resource.</summary>
    [JsonPropertyName("resource_sequence")]
    public long? ResourceSequence { get; set; }

    /// <summary>A value of <see cref="GrantUseOutcomes"/>; null once retention removed its entry.</summary>
    [JsonPropertyName("outcome")]
    public string? Outcome { get; set; }
}

/// <summary>A page of a grant's use chain to read (<see cref="GrantsClient.GrantUses"/>).</summary>
public sealed class GrantUsesParams
{
    /// <summary>Uses a page, 1 to 500; null for the NA's default (100).</summary>
    public int? Limit { get; set; }

    /// <summary>The previous page's <see cref="GrantUses.NextBefore"/>: a <c>use_sequence</c>.</summary>
    public int? Before { get; set; }
}

/// <summary>A page of a grant's use chain, newest first.</summary>
public sealed class GrantUses
{
    /// <summary>The grant.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary>The positions of the chain.</summary>
    [JsonPropertyName("uses")]
    public List<GrantUseSummary> Uses { get; set; } = [];

    /// <summary>The cursor of the next page (the last position's <c>use_sequence</c>); null on the last page.</summary>
    [JsonPropertyName("next_before")]
    public int? NextBefore { get; set; }
}

/// <summary>A grant an operator revoked (<see cref="GrantsClient.RevokeGrant"/>): the NA's revocation and its store entry.</summary>
public sealed class GrantRevoked
{
    /// <summary>The grant.</summary>
    [JsonPropertyName("grant_id")]
    public string GrantId { get; set; } = "";

    /// <summary><see cref="GrantStatuses.Revoked"/>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "";

    /// <summary>The revocation, signed by the NA.</summary>
    [JsonPropertyName("revocation")]
    public GrantRevocationRecord Revocation { get; set; } = new();

    /// <summary>The revocation's store entry.</summary>
    [JsonPropertyName("entry")]
    public EvidenceStoreEntry Entry { get; set; } = new();

    /// <summary>SHA-256 hex of the entry's canonical JSON.</summary>
    [JsonPropertyName("entry_digest")]
    public string EntryDigest { get; set; } = "";
}

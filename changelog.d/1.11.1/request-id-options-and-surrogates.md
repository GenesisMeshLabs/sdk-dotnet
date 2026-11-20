### Added

- **`GenesisMeshException.RequestId`**: the NA's ID of the request
  (`error.request_id`, or the answer's `X-Request-ID` header), which was read
  and dropped. Each field of the NA's error is now read on its own: one of
  another kind than expected (a numeric `code`) no longer drops the others.
- **`JudgementSubmission.Remediation` and `ResourceChange.Remediation`**: the
  remediation state the NA sends with a judgement and with a change, which
  the models dropped.

### Changed

- **A boundary evaluation's context is checked for secret material only.**
  Its size was held to the 16 KiB limit of evidence metadata, with the code
  `evidence_secret_material`, though the NA takes up to 64 KB and from 1.11.2
  answers `400 invalid_context` beyond that. The size is now the NA's to
  judge, as in the TypeScript SDK.
- **A signing client without a key ID sends no admin request.** The request
  went out with an empty `X-Admin-Key-Id` and came back `401`; it is now an
  `InvalidOperationException` that names `ClientOptions.KeyId`.

### Fixed

- **A string that holds half of a surrogate pair is refused before anything
  is signed.** `System.Text.Json` writes it as U+FFFD, so a request named
  another value than the caller passed (`Attestation.Issue` issued for a
  subject with a replacement character). In a request's body, path or query
  it is now a `StrictJsonException` (`lone_surrogate`), as the recorders
  already refused it.
- **`ClientOptions.Headers` and `KeyId` are checked when the client is
  built.** A header value with a line break added a header of its own, and a
  header named `X-Admin-...` was merged with the SDK's; a `KeyId` with a line
  break or a letter outside ASCII failed at the first admin request. Each is
  now an `ArgumentException` from the constructor.

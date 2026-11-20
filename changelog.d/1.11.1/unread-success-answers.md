### Fixed

- **A success answer that is not what the route returns is an error, not a
  result.** When something answered 2xx in the NA's place (a proxy's empty
  200 or 204, an error envelope under a success status), calls that return
  the answer gave `null` from a non-nullable result or, for the envelope, an
  object of defaults (an attestation with the ID `""`), calls that unwrap it
  threw `NullReferenceException`, and calls without a result
  (`Attestation.Revoke`, `Attestation.SavePolicy`) returned normally, also
  for an HTML page. Such an answer now throws `NetworkException` with the
  code `response_body_unreadable`: no body or `null` where a result is due,
  JSON that is not an object of the route's type (an array, a string, a field
  of another type), or the NA's error envelope under a 2xx. A body that is
  not strict JSON throws `StrictJsonException`, as before. A call without a
  result still takes a success without a body. An object that merely lacks
  the route's fields (`{}`) is still read, as an object of defaults.
- **`Health.Readiness` follows the same rule.** An empty 200 gave `null`, and
  a 200 carrying the `service_not_ready` envelope a not-ready `Readiness`;
  both now throw. A `503` still returns the not-ready checks.

### Upgrading

- **Catch `NetworkException` where you caught `InvalidOperationException`
  for an empty answer.** A 2xx whose body is `null` threw
  `InvalidOperationException("genesismesh: empty response")`, and JSON of
  another type a bare `JsonException`; both are now `NetworkException` with
  `Code` `response_body_unreadable` (the `JsonException` is its inner
  exception).

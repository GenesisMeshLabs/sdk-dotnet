### Fixed

- **A success answer that is not what the route returns is an error, not a
  result.** When something answered 2xx in the NA's place (a proxy's empty
  200 or 204, an error envelope under a success status), calls that return
  the answer gave `null` from a non-nullable result or an object of defaults
  (an attestation with the ID `""`), calls that unwrap it threw
  `NullReferenceException`, and calls without a result (`Attestation.Revoke`,
  `Attestation.SavePolicy`) returned normally, also for an HTML page. Such an
  answer now throws `NetworkException` with the code
  `response_body_unreadable` and the status; a body that is not strict JSON
  throws `StrictJsonException`, as before. A call without a result still
  takes a success without a body.

### Upgrading

- **Catch `NetworkException` where you caught `InvalidOperationException`
  for an empty answer.** A 2xx whose body is `null` threw
  `InvalidOperationException("genesismesh: empty response")`, and JSON of
  another shape a bare `JsonException`; both are now `NetworkException` with
  `Code` `response_body_unreadable` (the `JsonException` is its inner
  exception).

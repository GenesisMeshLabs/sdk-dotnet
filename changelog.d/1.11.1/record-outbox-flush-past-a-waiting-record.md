### Fixed

- **A flush of the record outbox goes on past a record the NA answered but
  did not admit.** `FlushRecords` ended at the first record that stayed
  pending, whatever the reason, so one break-glass record whose executor key
  was not registered yet held every observation, grant use and remediation
  record behind it. The run now ends only when the NA cannot take records:
  no answer, an answer that cannot be read, a redirect, a `5xx`, or an
  answer about the caller or the store rather than the record (`401`,
  `403`, `404`, `408`, `429`). A record with any other answer waits alone
  with its own backoff; when it is a grant use, the later uses of the same
  grant wait with it, since they would leave a gap.
- **An observation no longer goes before the break-glass record or grant use
  of the same change.** The NA judges an observation once, when it admits
  it, against the records it holds then. A flush sent observations while a
  break-glass record or grant use of the same resource waited, for example
  in its backoff, and the NA judged the change unrecorded for good. Such
  observations now wait with that record.

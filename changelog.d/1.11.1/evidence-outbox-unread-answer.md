### Fixed

- **The evidence outbox keeps a record when a success answer does not say
  the NA admitted it.** `EvidenceStore.Enqueue` and `FlushPending` removed a
  record on any 2xx answer to `POST /evidence/execution`: an empty body, a
  `204`, `{}` or another object, as a proxy or gateway answering in the NA's
  place gives. `Governance.GovernedAction` then returned no queued record,
  and a submission that was null or carried no status the NA sends: the
  signed record of a change that was made was in
  neither the NA nor the outbox. Such an answer now leaves the record pending
  (`response_body_unreadable`), as the record outbox already did; when the NA
  did hold it, the next flush gets `duplicate`.

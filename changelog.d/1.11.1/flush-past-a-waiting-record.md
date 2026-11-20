### Fixed

- **One record the NA does not admit yet no longer holds back the whole
  evidence outbox.** `FlushPending` ended its run at the first record that
  was neither admitted nor a dead letter, whatever the failure. A record the
  NA answered with `resource_chain_gap`, `evidence_chain_gap`,
  `evidence_unknown_executor` or a disabled store was tried again at every
  flush, and no record behind it, of any resource, was ever sent. The run now
  ends only when the NA cannot take records: no answer, an answer that cannot
  be read, a `429` or a `5xx`. A record the NA answered but did not admit
  waits with its own backoff and holds back only the records that chain from
  it.

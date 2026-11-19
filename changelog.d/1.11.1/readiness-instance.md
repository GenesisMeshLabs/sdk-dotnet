### Fixed

- **`Readiness.Instance` is now `string?`.** From core 1.11.2, `GET /readyz`
  names the answering instance (and `db_path`) only to a request signed by a
  read-tier operator key; a probe gets the status and the checks. The SDK
  declared `Instance` as always sent and gave `""` when it was not; it is now
  `null` when the NA leaves it out.

### Upgrading

- **`Readiness.Instance` is `null`, not `""`, when the NA does not name the
  instance.** Code that compared it with `""` should check for `null`.

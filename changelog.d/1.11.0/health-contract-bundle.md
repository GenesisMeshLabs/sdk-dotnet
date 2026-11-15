### Added

- **`NAHealth.ContractBundle`: the contract bundle the Network Authority was built with.** From 1.11.0 `GET /health` reports `contract_bundle`, with `bundle_version` and `contract_digest`. `gm.Health.Status()` returns it as `NAContractBundle`, so when the SDK refuses a record with an unknown field, you can tell which contract the NA speaks. It is null from an older NA. Without the property, the live contract check refused the new key (`health_status: unmodeled keys contract_bundle`) against the core's `main`.

### Fixed

- **A conformance receipt counts only the vectors whose test passed.** The receipt was written by a separate test from the vectors the theory selects, so a run that filtered out or failed vectors still showed every one as run, and the contract tool's `receipt-check` could not notice. Each theory row now counts itself after its assertions in a class fixture (`ReceiptCollector<TRunner>`), which writes the receipt when the runner's class is done. The selection check stays in `EveryKindIsRunOrListedAsNotRun`.

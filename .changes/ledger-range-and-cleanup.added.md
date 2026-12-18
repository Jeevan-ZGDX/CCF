Added `GET` and `HEAD /node/ledger_range` endpoints to download committed ledger entries across chunk boundaries and updated ledger chunk cleanup to verify truncated local chunks against reconstructed read-only archives.
See [Ledger and Snapshots](doc/operations/ledger_snapshot.rst#committed-ledger-ranges) for details.

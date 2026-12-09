# Operations & Update Runbook

Per [SPEC.md](SPEC.md) Section 8 (`S20`), updates are manual in v1.

## Updating Binaries (Windows & Linux)
1. Build or download the tagged release binaries (`meshhub`, `meshagent`, `meshctl`) and verify checksums.
2. Stop the running service/daemon (`meshagent` / `meshhub`).
3. Replace the binary; keep existing config, keys, and SQLite database intact.
4. Start the service/daemon and verify `meshctl status`.

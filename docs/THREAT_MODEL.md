# Threat Model

Derived from [SPEC.md](SPEC.md) Sections 3 and 8 (`S1`–`S24`).

## Trust Boundaries
1. **Tailnet / Network:** Untrusted. Every peer connection uses QUIC + TLS 1.3 mutual authentication (`VerifyPeerCertificate` against the current signed manifest). Every Device ↔ Hub connection uses pinned TLS 1.3 (`hub_pin`).
2. **Coordination Hub (`meshhub`):** Untrusted. Stores manifests, invites, join requests, enrolment offers, address hints, and tombstones. Cannot forge membership, read file contents, or approve joins (verified via 6-digit join codes / 8-word fingerprints).
3. **Target Device (`meshagent`):** Enforces all authorization (`presence`, `files.*`, `actions.run`, `shell`, `audit.read`) per request against the latest validated manifest.

## Key Threats & Mitigations
- **Manifest tampering / rollback / hub forgery:** Canonical payload bytes signed by `admin_pub`; monotonic `version == stored + 1` + `prev_hash` + sequential catch-up (`S6`, `S21`, `S23`).
- **Path traversal & symlink escape:**
  - *Linux:* `openat2` (`RESOLVE_BENEATH`) or `O_NOFOLLOW` segment walk; reject FIFOs/devices/sockets (`S7`).
  - *Windows:* Reject `..`, UNC/`\\?\` paths, NTFS symlinks, and junctions/reparse points (`S7`).
- **Command injection & orphan processes:** `argv`-only execution (no shell), RE2 parameter regexes, Unix process-group kill (`-pgid`) / Windows Job Objects (`S8`).
- **Privilege escalation:** Refuse root (Linux) and elevated Administrator tokens (Windows) by default (`S9`).
- **Hub DoS / replay:** Hub-issued 16-byte challenge nonces (no client clock reliance, `S19`), separate `rate_limits` table surviving row cleanup (`S11`).
- **Secrets in logs:** Redaction + automated log-output tests (`S2`, `S12`).

# Encrypted Device Mesh: Specification v0.3

**Version 0.3 | 9 December 2026 | Supersedes v0.2.1 | Audience: AI coding assistants and human developers | Status: planning, ready for Phase 0**

This version updates v0.2.1 to build **Windows + Linux natively first** (deferring the Android app to Section 15 / Phase 6a) and enables the **Admin role on Windows and Linux**. Appendix C lists the v0.2.1 → v0.3 changes.

---

## 0. Rules for the builder (read first)

1. Read this whole document before writing code. Build one phase at a time, in order. Do not start a phase until the previous phase's acceptance tests and gate (section 11.3) pass.
2. Never write your own cryptography. Use only the primitives in section 4. A library not named here may be used only after you read its documentation, check that it is maintained and licensed, pin its exact version and record it in `docs/DECISIONS.md`. If you need a primitive that section 4 does not list, stop and ask.
3. Never weaken a security rule to make a test or demo pass. If a rule blocks you, report it instead.
4. Do not invent APIs, packages or flags. Before using a library, read its official documentation for the exact pinned version and confirm the function exists. If unsure, say so.
5. Do not add features outside the current phase. Put ideas in `docs/IDEAS.md`.
6. If this spec is ambiguous, choose the safer option, record the choice and reason in `docs/DECISIONS.md`, and tell the user.
7. Write tests together with the code. Never claim something works unless you ran it and saw it pass.
8. Never log, persist in plaintext, commit or transmit private keys, the emergency key, the lock password or file contents. A join token may be shown once in a QR code and sent once over TLS to the hub, and nowhere else.
9. Bound and validate every message size, path, string length and counter (section 8).
10. Use only free tools. Do not add paid services.
11. Pin exact versions of all Go modules and Gradle dependencies before phase 0. Run `govulncheck` for Go, and enable Gradle dependency verification and a vulnerability scan for Android.

---

## 1. What we are building

A personal, end-to-end encrypted device mesh. A user creates a group and adds their devices (Linux laptops, servers, Android phones). From any device in the group the user can see which devices are online, browse and transfer files to or from any other device, run pre-approved commands, and open a terminal on devices that allow it. Each device enforces its own permission rules. A signed group manifest, not a server, decides who is a member.

**Purpose:** a tool for the author's own use and a portfolio project. Other people may use it later, but only after an outside security review.

**In scope for phases 0–5 (v1):** Windows and Linux agent (`meshagent`), command-line tool (`meshctl`), coordination hub (`meshhub`), QR/code join with admin approval, per-device permissions, files in both directions, resumable transfers, saved commands, terminal (Linux), audit log, device removal, lock (destroy group) and emergency-key recovery.

**Out of scope for phases 0–5 (deferred to Section 15):** Android app (Phase 6a), iPhone, Mac, screen view or control, own public relay, folder sync, email accounts, public users.

---

## 2. Decisions already made

| Topic | Decision |
|---|---|
| Network | Tailscale (free personal plan) carries traffic in phases 0–5 but is treated as untrusted. The app authenticates and encrypts everything itself, between devices and to the hub |
| Agent language | Go |
| Peer protocol | QUIC (`quic-go`) with TLS 1.3 mutual authentication using device identity keys |
| Hub protocol | HTTPS (TLS 1.3) with the hub's public key pinned in every device (`hub_pin`). Requests are signed with hub-issued challenge nonces (section 5.5) |
| Platforms | Windows and Linux natively in v1 (Phases 0–5). Android app deferred to Phase 6a (after Windows + Linux mesh works) |
| Admin role | Windows and Linux in v1, using a passphrase/OS-keyring-protected `admin_key` (D10) |
| Distribution | Static Go binaries (`meshagent`, `meshctl`, `meshhub`) |
| Cost | Zero. No domain, no VPS |
| Development host | Native Windows + Linux (no VM/WSL2 required) |
| After phase 5 | Android app (Phase 6a), own relay (Phase 6b), screen view (Phase 8). See section 15 |

---

## 3. Architecture and trust

### Components
- **Agent (`meshagent`):** Go daemon on Linux. Serves files, actions and terminal. Talks to the hub. Enforces permissions.
- **CLI (`meshctl`):** Go command-line controller.
- **Android app:** UI controller, plus an agent role (phone as target) through a foreground service.
- **Hub (`meshhub`):** stores manifests, join requests, enrolment offers, last-seen address hints, push tokens and tombstones. It can lose or delay data but must not be able to forge membership or read traffic.
- **Core library (`core`):** shared Go code for keys, manifest, protocol and transfers. Used by agent, CLI, hub and, if the Phase 0 spike succeeds, by Android through `gomobile`.

### Trust rules
1. The tailnet is untrusted. Being on it grants nothing.
2. The hub is untrusted. A hub compromise must not allow adding a device or reading data.
3. Only signed manifests define membership. Only the target device decides what a controller may do.
4. All network code sits behind a `Transport` interface (`Dial`, `Listen`, `Close`). No other code imports Tailscale or network-specific packages.
5. Every device pins the hub: it stores `hub_pin` (section 4.2) when it creates or joins a group and refuses any other hub key. When the first device creates a group, `meshhub` prints its fingerprint as 8 words (4.2) at startup and the user compares it with the app.

### Streams and framing
Every QUIC connection carries typed bidirectional streams, one stream per request or file transfer. A stream starts with one type byte and one protocol version byte (`0x01`). After that every message is a 4-byte big-endian length followed by that many bytes of Protocol Buffers (definitions in `proto/`). Control, list, action and audit messages are at most **1 MiB**. On the `files` stream a `WriteChunk` carries at most **4 MiB** of data plus **64 KiB** of overhead. A larger length resets the stream. An unknown type resets the stream.

| Type byte | Stream | Purpose |
|---|---|---|
| `0x01` | `control` | hello, manifest sync, heartbeat, tombstones (`Destroy`) |
| `0x02` | `files` | list, stat, read, write |
| `0x03` | `shell` | interactive terminal |
| `0x04` | `actions` | saved commands |
| `0x05` | `reserved` | future screen streaming |

---

## 4. Cryptography, identity and encodings

### 4.1 Keys
Each device has an **identity key**. Admin devices also have a separate **admin key**. They are never the same key.

| Key | Where | Used for | Rules |
|---|---|---|---|
| Identity key | Every device | TLS peer authentication, Device ID, signed hub requests | **Linux:** Ed25519 or P-256 in a file with mode `0600` in the user config directory. **Windows:** Ed25519 or P-256 with owner-only file ACLs in the user config directory. **Android (Phase 6a):** ECDSA P-256 in Android Keystore (`setUserAuthenticationRequired(false)`). Never leaves the device |
| Admin key | Admin devices only | Signing manifests and admin hub requests | **Windows & Linux (v1):** Ed25519 or P-256 encrypted with a passphrase (or OS keyring), unlocked on admin actions. **Android (Phase 6a):** ECDSA P-256 in Keystore, `BiometricPrompt` required for every signature |
| Emergency key | Paper, offline | Recovery manifests | See 4.3 |
| Lock key | Derived on demand | `Destroy` messages | See 4.3 |

**Promoting a member to admin:** the device creates an admin key and returns `admin_pub` with a proof of possession—a signature by the admin key over the ASCII text `mesh-admin-pop-v1` followed by `group_id` (16 raw bytes), `Device ID` (32 raw bytes) and `admin_pub` (raw bytes). The approving admin verifies it before signing the manifest.

### 4.2 Encodings and derived values
Go and Kotlin must produce identical bytes.

| Item | Exact rule |
|---|---|
| `alg` names | `ed25519` or `p256`. Anything else is rejected |
| Public keys | Ed25519: 32 raw bytes. P-256: 65-byte uncompressed SEC1 point (`0x04 \|\| X \|\| Y`) |
| Signatures (application level) | Ed25519: 64 raw bytes. P-256: 64 raw bytes, `r` then `s`, 32 bytes each (IEEE P1363). Convert from the DER output of Android Keystore. TLS uses its own encoding |
| Device ID | Lowercase hex of `SHA-256` over: `alg` name in ASCII, the byte `0x3A` (`:`), the identity public key bytes |
| Admin key hash | Lowercase hex of `SHA-256` over: admin `alg` name, `0x3A`, admin public key bytes |
| `hub_pin` | Lowercase hex of `SHA-256` over: hub `alg` name in ASCII, `0x3A`, hub public key bytes |
| `group_id` | 16 random bytes, written as 32 lowercase hex characters in JSON. Every signing input uses the raw 16 bytes |
| Manifest hash | `SHA-256` of the exact payload bytes |
| Join code | `SHA-256` over: join token (16 bytes), the new device's identity key input (`alg` name, `0x3A`, public key bytes), the admin Device ID (32 raw bytes). Read the first 4 digest bytes as a big-endian unsigned integer, take it modulo `1,000,000`, print 6 digits with leading zeros |
| Fingerprint words | `SHA-256` over: `alg` name, `0x3A`, public key bytes (using the exact same digest as `hub_pin` when fingerprinting the hub). Take the first 88 bits as eight 11-bit numbers and map each to the official BIP-39 English wordlist |
| Test vectors | Every row has vectors in `testvectors/` that both Go and Kotlin must pass |

### 4.3 Primitives

| Purpose | Choice | Notes |
|---|---|---|
| Peer transport | TLS 1.3 only, inside QUIC, mutual authentication | Certificates are self-signed containers for the identity key, with fixed validity `2020-01-01` to `2099-12-31`. Dates and CA chain are ignored. `VerifyPeerCertificate` accepts a peer only if its identity key is in the current manifest (see 5.3). Kotlin or Java TLS stacks must skip date checks too, which is moot if the Go core does the TLS. Go uses the Android key through a `crypto.Signer` that calls back into Kotlin (decision D1b); Keystore returns DER, which Go ECDSA signers expect |
| Hub transport | HTTPS, TLS 1.3 | Hub uses a self-signed `ed25519` (or `p256`) key. Devices pin `hub_pin` (4.2). Requests are also signed (5.5) |
| Hashes | SHA-256 | |
| Emergency key | 32 random bytes shown as 24 BIP-39 words (encoding only, checksum verified) | Recovery seed = `HKDF-SHA256` (`golang.org/x/crypto/hkdf`) over the 32 bytes, empty salt, info text `mesh-recovery-ed25519-v1`, 32 bytes out, used as an Ed25519 seed. Use the official English wordlist and a BIP-39 package that passes the official test vectors (candidate: `tyler-smith/go-bip39`, verify before use). Shown once, never stored. Only the public key goes in the manifest |
| Lock key | Argon2id (`golang.org/x/crypto/argon2`) from lock password and random salt | Bounds checked when validating a manifest: memory 32 to 128 MiB (default 64), passes 3 to 10 (default 3), lanes 1 to 8 (default 4), salt 16 or 32 bytes. The 32 output bytes become an Ed25519 seed. Password minimum 12 characters, never stored |
| Randomness | `crypto/rand` (Go), `SecureRandom` (Android) | Never `math/rand` |
| Manifest parsing | Strict JSON | Verify signatures over the received payload bytes before parsing. Reject duplicate keys, unknown fields, non-integer numbers and anything over 64 KiB |

---

## 5. Data model

### 5.1 Manifest
UTF-8 JSON stored as payload bytes plus a list of signatures over those exact bytes.

| Field | Meaning |
|---|---|
| `v` | Format version, `1` |
| `group_id` | See 4.2 |
| `version` | Integer from `1`, increases by exactly `1` |
| `prev_hash` | `SHA-256` of the previous payload bytes. Empty for version `1` |
| `created_at` | UTC time, informational only, never used for decisions |
| `state` | Always `active`. A destroyed group has no manifest, only a tombstone (6.8) |
| `kind` | `normal` or `recovery` |
| `hub_pin` | `SHA-256` of the hub public key (`alg:pubkey`), lowercase hex (4.2) |
| `devices` | List of: `id` (Device ID), `name`, `identity_pub`, `identity_alg`, `admin_pub` and `admin_alg` (admins only), `role` (`admin` or `member`), `platform` (`linux` or `android`) |
| `permissions` | List of: `target` device id, `source` (a device id or `all-members`), `capabilities`, `root aliases`. An alias is a logical name such as `docs`. Each target maps aliases to real folders in its own local config, never in the manifest. Empty until set |
| `recovery_pub` | Public key of the emergency key |
| `lock` | Public key, salt, Argon2id parameters |
| `effective_at` | Only on `recovery` manifests |

Network addresses are not in the manifest. Devices report them to the hub unsigned, and they are hints only.

### 5.2 Rules a device must check before accepting a manifest
1. `group_id` matches the stored group.
2. `version` equals stored version plus `1` (catch-up in 5.3).
3. `prev_hash` equals `SHA-256` of the stored payload.
4. **Kind `normal`:** at least one valid signature by an `admin_pub` listed in the previous manifest. **Kind `recovery`:** a valid signature by the previous manifest's `recovery_pub`, a new `recovery_pub` different from the old one, and it is not applied before `effective_at` (6.9).
5. Strict parsing and limits (4.3). Every Argon2id parameter is inside its bounds, every device entry has valid keys and a unique ID, every admin has an `admin_pub`, and at least one admin exists in every manifest.
6. The highest accepted version is stored on disk. A lower version is never accepted.
7. If an admin-signed `normal` manifest and a pending `recovery` manifest both claim version `N+1`, the admin-signed one wins and the recovery one is discarded. This is how an admin cancels a recovery.
8. After acceptance, close all connections from devices no longer listed and re-check open sessions against the new permissions.
9. `Destroy` messages are checked against `lock.pub` in the device's **current** trusted manifest.

### 5.3 Discovery and catch-up
- A device that is behind fetches every missing version in order and checks each one against 5.2. It never jumps ahead.
- Online devices poll the hub for new manifests every 60 seconds.
- When the TLS callback sees an unknown peer ID, it refreshes the manifest chain from the hub once and checks again before rejecting. This refresh is limited to one per peer ID per minute.
- A newly joined device retries dialing existing peers with back-off for up to 2 minutes, to cover peers that have not polled yet.

### 5.4 Hub database (SQLite)

| Table | Columns |
|---|---|
| `groups` | `group_id, created_at` |
| `manifests` | `group_id, version, kind, status (active \| pending_recovery), payload, signatures, received_at` — `PRIMARY KEY (group_id, version)` |
| `invites` | `id, group_id, created_by, token_hash, max_uses (1), used, expires_at` |
| `join_requests` | `id, group_id, token_hash (UNIQUE), new_identity_pub, alg, name, platform, code, status, created_at, expires_at` |
| `enrol_offers` | `offer_id, identity_pub, alg, name, platform, status, group_id, created_at, expires_at` |
| `devices_seen` | `group_id, device_id, last_seen, addr_hint, push_token` |
| `tombstones` | `group_id, destroy_message, received_at` |
| `challenges` | `nonce_hash, expires_at, used` |
| `rate_limits` | `key, window_start, count` (kept separately, not deleted with request rows) |

**Hub rules:** store token hashes only, delete expired rows (never deleting `rate_limits` counters), never log request bodies, hold no file contents or commands. When a valid admin-signed `normal` manifest arrives for `(group_id, version)` where a `pending_recovery` row exists at the same version, the hub atomically replaces the `pending_recovery` row with the `normal` manifest (`status = active`).

### 5.5 Hub request authentication
The hub never trusts a device clock. Replay protection uses nonces the hub issues:
- The device asks the hub for a challenge: 16 random bytes, valid 60 seconds, usable once, stored as a hash.
- The device sends `device_id`, `nonce` (16 bytes), and a signature over the exact byte sequence:
  `"mesh-hub-req-v1" || 0x0A || nonce_raw_16B || 0x0A || method_ascii || 0x0A || path_and_query_ascii || 0x0A || sha256_body_raw_32B`
  (Empty bodies hash `""`; identity key signs member requests, admin key signs admin requests.)
- The hub checks that the signer is in the group's latest manifest (or matches the `enrol_offers.identity_pub` for offer polling) and that the nonce is unused and unexpired.

| Endpoint | Who may call | Authentication |
|---|---|---|
| Create group | Anyone | Body is manifest version 1 with valid self-signature. Rate-limited per source address |
| Get manifest chain | Members | Member-signed request |
| Put manifest | Admins | Admin-signed request, and manifest passes 5.2 |
| Submit recovery manifest | Holder of `recovery_pub` | Rate-limited per source address (`rate_limits`). Hub checks `kind == recovery`, `version == latest + 1`, `prev_hash == SHA-256(latest.payload)`, `new recovery_pub != latest.recovery_pub`, and valid signature under `latest.recovery_pub`. Stored with `status = pending_recovery` |
| Create invite | Admins | Admin-signed request |
| Submit join request | Holder of an invite token | Token proof (`UNIQUE(token_hash)`). At most 5 pending per group, 10 attempts per source address per hour |
| List or approve join requests | Admins | Admin-signed request |
| Post enrolment offer | Anyone | Rate-limited per source address (max 5 active offers per IP, 10/hour). 10-minute lifetime |
| Poll enrolment offer | Creator of the offer | Signed with the offer's `identity_key` (verified against `enrol_offers.identity_pub`) + hub challenge nonce. Returns only `{status, group_id}` |
| Update address or push token | Members | Member-signed request |
| Request wake | Members | Member-signed request, rate-limited |
| Post or read tombstone | Anyone | The `Destroy` message verifies itself. Reads are open |

---

## 6. Protocols

### 6.1 Create a group (first device)
1. Generate the identity key (and the admin key on Android) and a random `group_id`.
2. Connect to the hub. Compare the hub fingerprint (8 words) with the one `meshhub` printed, then store `hub_pin`.
3. Generate the emergency key. Show the 24 words once. The user must re-enter three randomly chosen words before continuing.
4. The user sets the lock password (minimum 12 characters, entered twice). Derive the lock key with a random salt and the default Argon2id parameters.
5. Build manifest version 1 with this device as the only admin, including `recovery_pub`, `lock` and `hub_pin`. Sign it with the admin key (biometric) and upload it.
6. The app warns until a second admin exists.

### 6.2 Join by QR
1. An admin device requests an invite (admin-signed): a random 16-byte token, valid 10 minutes, one use. The QR holds the hub address, `hub_pin`, `group_id`, the token, the admin Device ID and the admin key hash.
2. The new device scans it, generates its identity key, connects to the pinned hub and submits a join request with the token, identity public key, `alg`, `name` and `platform`.
3. The hub checks the token hash, expiry, uniqueness (`UNIQUE(token_hash)`), and unused status, and stores the request.
4. Both devices compute the join code (4.2) and show it. The new device uses the token, its own key and the admin Device ID from the QR. The admin uses the public key it received from the hub. If the hub swapped the key, the codes differ.
5. The admin sees `name`, `platform`, time and code, compares with the new device's screen, and taps Approve (`BiometricPrompt`).
6. The admin signs manifest `version+1` adding the device as a member with `presence` only (section 7) and uploads it. The invite becomes used.
7. The new device connects with its newly added `identity_key`, fetches the manifest chain via a **member-signed request** (5.5), checks every manifest against 5.2, and verifies its trust anchor: the hash of the signing `admin_pub` equals the admin key hash from the QR.
8. Limits are in 5.5.

### 6.3 Join a headless device (server)
The server has no `group_id` or token, so the flow starts with an offer:
1. The user runs `meshagent enroll` with the hub address and compares the hub fingerprint words. The agent generates its identity key and posts an enrolment offer (public key, `name`, `platform`) to the hub. The offer lives 10 minutes.
2. The agent prints the `offer_id` and its own key fingerprint as 8 words.
3. In the admin app the user chooses **Add server** and scans or types the `offer_id`. The app fetches the offer and shows `name`, `platform` and the 8 words. The admin compares them with the terminal and approves.
4. The admin signs manifest `version+1` adding the device. The hub links the offer to the `group_id`.
5. The agent polls the hub with `offer_id` signed by its `identity_key` and a hub nonce to receive `{status, group_id}`. Once approved, it fetches the manifest chain using a **member-signed request** (5.5), prints the signing admin's fingerprint as 8 words (4.2), and requires the user to type `yes` after comparing it with the app's security screen. This is the agent's trust anchor.

### 6.4 Connection and authorization
1. Dial the peer through the `Transport` using the address hint.
2. QUIC with TLS 1.3 mutual authentication. The callback requires the peer's identity key to be in the current manifest, with the refresh step from 5.3.
3. On the control stream both sides send `Hello`: `group_id`, manifest version and hash. If the versions differ, the device that is behind fetches the missing versions in order, from the peer or the hub, and checks each one.
4. For every request on every stream the target checks that the requester is in the manifest, that the capability is granted for this target and requester, and that the arguments are valid. Otherwise it returns a generic denied error and writes an audit entry.
5. If a tombstone exists for the `group_id`, close the connection.

### 6.5 Files
- **Operations:** `List(path, cursor, limit)` returns up to 5,000 entries and a next cursor (`List("", cursor, limit)` returns the target's configured root aliases); `Stat(path)`; `Read(path, offset, length)`; `WriteBegin(path, size, chunk_size, sha256, overwrite)`; `WriteChunk(index, data, sha256)`; `WriteStatus`; `WriteEnd`. A size of `0` is a valid empty file.
- **Chunking & `.part`:** Chunk size default 1 MiB (allowed 256 KiB to 4 MiB). Each chunk carries its SHA-256. The whole-file SHA-256 is checked at the end. Data is written to a hidden `.part` file and renamed only after the final check. `.part` files are never listed or readable.
- **Resume:** after reconnecting, the receiver reports the chunk indexes it holds and the sender sends only the rest. Transfer state is saved on disk on both sides.
- **Overwrite & limits:** Writes never overwrite an existing file unless the request sets `overwrite` and `files.overwrite` is granted. At most 4 concurrent transfers per peer.
- **Storage interface:** All file access goes through a `Storage` interface with two implementations:
  - **Linux storage:** paths are relative to a root alias that the local config maps to a folder. Open each path with `openat2` and `RESOLVE_BENEATH` (`golang.org/x/sys/unix`, Linux 5.6 or newer), or walk the path one segment at a time with `O_NOFOLLOW` on directory descriptors. Never follow a symlink out of the root. Reject anything that is not a regular file or directory (FIFOs, devices, sockets), `..` parts, absolute paths, NUL bytes and names over 255 bytes. Check free disk space before writing.
  - **Windows storage:** paths are relative to a root alias mapped in local config. Resolve and verify paths stay inside the root, rejecting `..`, UNC/`\\?\` paths, NTFS symlinks, and directory junctions/reparse points. Check free disk space with `GetDiskFreeSpaceExW` before writing; write `.part` in the target folder and rename atomically on completion.
  - **Android storage (Phase 6a):** roots are folder trees the user picked in the document picker (persisted URI permission), so there are no POSIX paths. Kotlin implements the interface on `ContentResolver`. Write the `.part` file inside the chosen tree through a seekable `ParcelFileDescriptor` opened in `rw` mode, which resume needs and which avoids a second copy. Finish with `DocumentsContract.renameDocument`; if `overwrite == true` and the destination already exists, delete/replace the existing target document only after the `.part` whole-file SHA-256 passes (since some providers auto-rename on `renameDocument`). If the provider refuses rename, copy then delete and report it. Read free space from the descriptor's filesystem (`Os.fstatvfs`) when the provider allows it; if it cannot be determined, fail safe. The Go core never opens `content://` addresses: Kotlin passes it streams or descriptors.

### 6.6 Actions
- Defined only on the target in `actions.yaml`: `id`, `argv` list (never one shell string), optional typed parameters checked with Go RE2 regular expressions only, `timeout` (default 60 s), cap of 64 KiB on combined stdout and stderr.
- A controller requests an action by `id` and parameters. The agent inserts parameters as separate `argv` entries, never through a shell.
- The process runs in its own process group (Linux `Setpgid`) or **Windows Job Object** (`TerminateJobObject`) as the agent's unprivileged user. On timeout or disconnect the whole process tree is killed. The result is the exit code and truncated output.

### 6.7 Terminal
- The `shell` capability is off by default. Enabling it needs both an admin-signed manifest grant and a local opt-in on the target: `meshagent config set allow-shell=true` (default `false`).
- The PTY comes from a vetted library (candidate: `creack/pty`, verify it is maintained). It runs as the agent's unprivileged user, never root, and the agent refuses to run as root unless started with an explicit warning flag. Idle timeout 15 minutes, hard limit 8 hours, at most 3 sessions per target. When the QUIC connection drops, kill the PTY's process group.
- The audit log records session start, end and controller ID. Transcript recording is off by default and enabled per device.

### 6.8 Lock (`Destroy`)
- Message `Destroy {group_id, signature}`. The signature is made with the lock key over the ASCII text `mesh-destroy-v1` followed by the 16 raw `group_id` bytes. It is valid when it verifies under `lock.pub` in the device's **current** trusted manifest. It travels on the `control` stream and is posted to the hub `tombstones` table.
- The device that triggers it first sends `Destroy` over every open peer session and to the hub, then wipes its group data.
- Every device that accepts `Destroy` first forwards it over its own open sessions, then wipes keys, manifest, permissions and queued transfers. It keeps only the tombstone `{group_id, destroy_message}`, refuses that `group_id` forever, and tells the user. Its identity key stays for use in a new group.
- A wiped device can no longer authenticate former peers. So spreading relies on the sessions open at that moment and on the hub, where offline devices find the tombstone the next time they poll.
- There is no unlock. A new group is the only way forward.
- **Known limit:** if the lock password is changed later, a stale device holding the old manifest still accepts a `Destroy` made with the old password.

### 6.9 Recovery with the emergency key (implement last in phase 5 and flag for security review)
*Note: In v1, emergency-key recovery can be initiated from an Admin-capable Windows/Linux device (`meshctl`)* (and from Android once Phase 6a is added).
1. On a new device the user chooses **Recover group** and enters the 24 words. The app derives the recovery key, generates a new emergency key (shown once, with the same re-entry check), and signs a manifest of kind `recovery`. It adds the new device as admin, carries the new `recovery_pub`, optionally removes other admins, and sets `effective_at` to now plus a delay (default 1 hour).
2. Devices that receive it show a visible alert and do not apply it before `effective_at`.
3. Any current admin cancels it by publishing a normal admin-signed manifest at the same version (5.2 rule 7). The app offers a one-tap **Cancel recovery** that does this.
4. After it takes effect, the old emergency key verifies nothing, because the manifest carries a new `recovery_pub`.
5. The delay uses device clocks, and a hub can hide updates from offline devices. The delay is best-effort, and the UI says so.

### 6.10 Android as a target
- Foreground service with a persistent notification and a declared `foregroundServiceType`. Android documents a limit of 6 hours in any 24 for `dataSync` foreground services when an app targets Android 15 or higher, so do not use `dataSync`. Candidates are `remoteMessaging` or `specialUse` (a sideloaded app needs a justification for `specialUse`). Choose in Phase 3 after reading the current Android documentation, and record it. Stop the service when idle.
- Ask for the battery-optimization exemption. A push message from the hub through Firebase Cloud Messaging wakes the service. The payload carries only a wake signal. Wake requests are signed by a member and rate-limited.
- The identity key needs no biometric, so the wake handshake works with the screen off.
- FCM needs Google Play Services and a Firebase project (`google-services.json`). Phones without Play Services cannot be woken.
- Files are exposed only from folders the user picked. No all-files permission. No terminal and no arbitrary commands on Android.

### 6.11 Audit log
- Each target appends JSON lines: `time`, `controller ID`, `capability`, `path` or `action id`, `result`. Each line includes the hash of the previous line.
- On rotation, the first line of the new file stores the last hash of the previous file. Appends are serialized with a lock and flushed.
- `audit.read` takes a `cursor` and a `limit` and returns at most 1 MiB. No file contents or secrets in the log.

---

## 7. Permissions

New members start with **`presence` only**.

| Capability | Allows | Default |
|---|---|---|
| `presence` | See online status and device info | Granted to all members |
| `files.list` | Browse folders | Denied. An admin grants it per source device. Only roots the target has mapped are visible |
| `files.read` | Download | Denied, same rule |
| `files.write` | Upload new files | Denied, same rule |
| `files.overwrite` | Replace existing files | Denied |
| `actions.run` | Run saved actions by id | Denied |
| `shell` | Interactive terminal | Denied. Also needs the local opt-in (6.7) |
| `audit.read` | Read the audit log | Admins only |
| `screen.view`, `screen.control` | Reserved for later | Denied |

**Rules:** deny by default, an unknown capability means deny, the target enforces, only admin-signed manifests change permissions, changes apply immediately to open sessions.

---

## 8. Security requirements (all mandatory)

- **S1** No custom cryptography. Only section 4 primitives, and libraries recorded under rule 2.
- **S2** Private keys never leave their device or appear in logs, backups or crash reports.
- **S3** Mutual authentication on every connection, including device to hub (pinned key plus signed requests). Being on the tailnet grants nothing.
- **S4** Authorization is checked on the target for every request.
- **S5** Default deny everywhere. New members get `presence` only.
- **S6** Manifest rollback protection with the highest version on disk, and sequential catch-up.
- **S7** Path traversal, symlink and non-regular-file protection (6.5), covered by tests.
- **S8** Actions use `argv` lists, RE2 patterns and process-group kill. The terminal is the only shell.
- **S9** Agent runs unprivileged and refuses root by default.
- **S10** Limits and timeouts on message sizes, streams, sessions, transfers, processes, network operations and audit reads.
- **S11** Hub: rate limits that survive row cleanup, token hashing, expiry cleanup, challenge nonces.
- **S12** Logs and errors sent to peers are generic. No secrets, no file contents.
- **S13** Constant-time comparison for secrets and codes (`crypto/subtle`).
- **S14** Strict validation of all untrusted input. Fuzz every parser.
- **S15** Pin dependency versions. Run `govulncheck`, Gradle dependency verification and a vulnerability scan. Justify each dependency.
- **S16** Key storage: Android Keystore for both keys (identity without biometric, admin with biometric on every use), Linux `0600` file, optional OS keyring.
- **S17** TLS 1.3 minimum. Skipping CA verification is allowed only together with the manifest callback, with a test proving unknown keys fail.
- **S18** QR codes contain only a one-time token, public identifiers and hash values. The token is shown once.
- **S19** No security decision relies on device clocks, except the best-effort recovery delay. Hub-side expiry uses the hub's clock. Replay protection uses hub-issued nonces.
- **S20** Updates are manual in v1. Document the steps in `docs/RUNBOOK.md`.
- **S21** The hub is untrusted. Tests run a malicious hub and prove it cannot add a device or read data.
- **S22** Key separation: the identity key never signs manifests, and the admin key is never used for TLS.
- **S23** Manifest strictness: signed payload bytes, duplicate keys rejected, at least one admin in every manifest.
- **S24** Android is sideloaded. No all-files permission. The foreground service type is documented.

---

## 9. Repository layout and tooling

| Path | Contents |
|---|---|
| `proto/` | Protocol Buffers definitions for all messages |
| `core/` | Keys, encodings, manifest, `Transport` interface, `Storage` interface, protocol, transfers, audit |
| `hub/` | Coordination service with SQLite |
| `agent/` | Linux daemon |
| `cli/` | `meshctl` |
| `android/` | Kotlin app |
| `testvectors/` | Keys, Device IDs, join codes, fingerprint words, manifests and signatures shared by Go and Kotlin tests |
| `docs/` | `SPEC.md` (this document), `DECISIONS.md`, `THREAT_MODEL.md`, `IDEAS.md`, `NETWORK.md`, `RUNBOOK.md` |

**Tooling:** latest stable Go pinned in `go.mod`, `golang.org/x/sys`, a protobuf toolchain (`buf` or `protoc`), `staticcheck`, `govulncheck`, Android Studio with a current stable SDK (includes `adb`), `gomobile`, Gradle dependency verification. CI runs `go vet`, `staticcheck`, `govulncheck` and all Go tests on every push, plus the Gradle checks for Android.

---

## 10. Phase plan

Build in this order. Times are rough, for a beginner working part-time. Each phase ends with the gate in 11.3.

### Phase 0: Foundations (about 2 weeks)
- **Goal:** working tools and a proven QUIC file send.
- **Build:** install Tailscale on the phone, laptops and dev machine and record `tailscale netcheck` and `status` results in `docs/NETWORK.md`; create the repo, CI and tooling (section 9); send a file between two Linux machines over QUIC with mutual TLS and static test keys, streaming without buffering the whole file; one-week spike: build `core` into an Android library with `gomobile`, call it from a Kotlin test app, and test a Go `crypto.Signer` that signs through an Android Keystore P-256 key. Record decisions `D1`, `D1b`, `D9` and `D12`.
- **Done when:** a 200 MB file over Tailscale and a 1 GB file on the LAN arrive with matching SHA-256; an unknown key is rejected; the spike results and decisions are recorded.

### Phase 1: Identity and group (about 3 weeks)
- **Goal:** groups, signed manifests, QR join, hub with authenticated requests.
- **Build:** identity and admin keys; encodings and `testvectors/`; manifest create, sign, verify, chain and catch-up (5.2, 5.3); hub with pinned TLS, challenge nonces, signed requests and tables (5.4, 5.5); create group (6.1), QR join (6.2), headless enrolment (6.3); join code and fingerprint words; device list with online status.
- **Done when:** all manifest, join and hub-authentication abuse tests in section 12 pass; test vectors verify identically in Go and Kotlin; the malicious-hub test (S21) passes; a newly joined device connects to a peer that was a version behind.

### Phase 2: Files, phone as controller (about 2 weeks)
- **Goal:** browse and download laptop files from the Android app.
- **Build:** `files.list` and `files.read` with grants (6.4, 6.5, section 7); Linux storage with `openat2`; Android browse and download screens; audit entries (6.11).
- **Done when:** traversal, symlink and special-file tests pass; a device without the grant is denied and the denial is logged; a 200 MB download over Tailscale streams without loading the file into memory.

### Phase 3: Phone as a target (about 2–3 weeks)
- **Goal:** pull files from the phone and push files to it.
- **Build:** foreground service with the type chosen under `D11`, battery-exemption flow, folder picker, Android storage (6.5) with the `.part` file inside the picked tree, FCM wake (6.10), CLI commands to list, pull and push, clear offline messages.
- **Done when:** with the phone idle and its screen off for 30 minutes, a pull succeeds after the wake; an unreachable phone gives a clear offline message; nothing outside the picked folders is reachable; the results of the rename and free-space tests on the real phone are recorded.

### Phase 4: Reliability (about 2 weeks)
- **Goal:** fast transfers that survive bad networks.
- **Build:** chunking with hashes, resume, parallel streams, persistent queue, reconnect with back-off, keepalive, free-space checks (6.5).
- **Done when:** switching the phone from Wi-Fi to mobile data mid-transfer continues the transfer; killing and restarting the agent mid-transfer resumes it; a corrupted chunk is detected and re-fetched; a 1 GB and a 5 GB file complete; two transfers run in parallel; a full disk is handled without data loss.

### Phase 5: Control and safety tools (about 3 weeks)
- **Goal:** actions, terminal, permission screens, audit, revocation, lock and recovery.
- **Build 5a:** actions (6.6), terminal (6.7), admin permission screens, audit reading, device revoke. **Build 5b:** lock (6.8), emergency-key creation at group creation (6.1), recovery (6.9), single-admin warning.
- **Done when:** injection tests pass and grandchild processes die on timeout; shell is denied without both the grant and the local opt-in; a revoked device is disconnected within 10 seconds of the manifest reaching its peers; destroy wipes a test device, reaches an offline device through the hub, and the wiped device refuses the old group; recovery works with the delay and with cancel; the gate in 11.3 and the checks in 11.4 are complete; a demo script runs end to end.

---

## 11. Checks before, during, between and after development

### 11.1 Before starting (once)
1. Tailscale installed on every test device. Run `tailscale netcheck` and `tailscale status`, and note whether connections are direct or relayed and whether UDP works.
2. Read the campus network acceptable-use policy before leaving a remote-access machine running.
3. Prepare the always-on laptop: system updated, firewall on, no router port-forwarding, behaviour of the campus Wi-Fi login page and session expiry understood.
4. Development machine: install Go, a protobuf toolchain (`buf` or `protoc`), `staticcheck`, `govulncheck`, `gomobile` and Android Studio. On Windows use WSL2, a VM or a real Linux laptop for Linux agent and terminal testing.
   - *Current Windows host status (checked 7–8 Dec 2026):* `adb.exe` (`C:\Users\visha\AppData\Local\Android\Sdk\platform-tools\adb.exe`), `tailscale`, and `git` are installed; `go`, `buf`/`protoc`, `staticcheck`, `govulncheck`, `gomobile`, and `WSL2` are not yet installed.
5. Use a fresh empty repository folder. Do not put it inside an existing Flutter project.
6. Confirm the Android UI choice (`D9`). Recommended choice: **Native Kotlin (Jetpack Compose)**.
7. Repo, CI, linters and vulnerability scans working on an empty project. Pin exact versions of all Go modules and Gradle dependencies.
8. Create `docs/DECISIONS.md` and `docs/THREAT_MODEL.md` from sections 2 and 8.
9. For every library named here, confirm that it exists, is maintained and has a suitable licence. Record exact versions.
10. Set up a backup of the repository.

### 11.2 During every task (definition of done)
- Tests written and passing, including at least one failure-path test.
- All inputs validated and bounded. No panics on bad input. Timeouts set.
- No secrets or file contents in logs (add a test that checks log output).
- The security requirements touched (`S1`–`S24`) are named in the commit note.
- `DECISIONS.md` and `THREAT_MODEL.md` updated if the design changed.
- No new dependency without a recorded reason.

### 11.3 Between phases (gate)
1. Run all acceptance tests of this phase and of earlier phases (regression).
2. Walk through `S1`–`S24` for everything the phase touched.
3. Attack your own work with the relevant abuse tests from section 12.
4. Run `go vet`, `staticcheck`, `govulncheck` and the Gradle scans, and fix findings.
5. Update `THREAT_MODEL.md` with any new attack surface.
6. Tag a release, back up, and write a short phase report: what works, what is missing.
Do not start the next phase while any gate item fails.

### 11.4 After phase 5 (before anyone else uses it)
- Fuzz every parser listed in section 12 for at least an hour each and fix all crashes.
- Run a 24-hour soak test with the campus laptop and the phone.
- Drill the recovery tools: lose a phone, use the emergency key, use the lock, and check each outcome.
- Review dependencies and run all vulnerability scans.
- Manually review these code paths: manifest verification, the TLS callback, hub request signing, path resolution, action `argv` building, PTY handling, Android storage.
- Have an experienced security reviewer look at the design and code before inviting anyone else.
- Write the final report.

---

## 12. Test plan

- **Layers:** Unit tests; integration tests with two agents and a hub in one process; end-to-end tests on a real phone and laptops; a network matrix; failure injection.
- **Network matrix:** Same Wi-Fi; phone on mobile data; tailnet direct; tailnet through relay; phone switching Wi-Fi to mobile data mid-transfer; campus login session expiring; laptop sleep and wake; hub restart.

### Abuse tests (each must fail safely)

| Attack | Expected result |
|---|---|
| Tampered manifest, older version, wrong `prev_hash`, version gap | Rejected |
| Manifest signed by a non-admin, or by the identity key instead of the admin key | Rejected |
| Manifest with duplicate JSON keys, unknown fields, Argon2id parameters outside bounds, or no admin | Rejected |
| Reused or expired invite | Rejected |
| Same invite token submitted twice to fill pending queue | Rejected |
| Hub swaps the new device's key during join | Join codes differ, admin does not approve |
| Malicious hub tries to add a device | Other devices reject it |
| Hub request with a reused or expired nonce, wrong signer, or altered body | Rejected |
| Flood of group creations, join requests or enrolment offers | Rate limited, counters survive row cleanup |
| Client without the offer's private key polls an enrolment `offer_id` | Rejected |
| Unknown or revoked key connects | Handshake fails |
| Peer is one manifest behind when a newly joined device dials | Peer refreshes once, then accepts |
| Path with `..`, an absolute path, a NUL byte, a symlink out of the root, a FIFO or device file | Denied |
| Oversized frame or chunk | Stream reset, no crash |
| Action parameter like `'; rm -rf /'` or `$(cmd)` | Treated as literal text |
| Action that spawns a grandchild and times out | Whole process group killed |
| Shell request without the grant, or with the grant but without the local opt-in | Denied and audited |
| `Destroy` signed with the wrong key, or replayed against another group | Ignored |
| `Destroy` while a device is offline | Device finds the tombstone at the hub and wipes |
| Wiped device asked to rejoin the old group | Refuses |
| Recovery manifest before `effective_at` | Not applied |
| Recovery manifest signed with wrong `recovery_pub` or reusing old `recovery_pub` | Rejected |
| Admin manifest at the same version as a pending recovery | Admin manifest wins |
| Old emergency key used after a recovery took effect | Rejected |
| Audit log rotated, then one line altered | Chain break detected |

**Fuzz targets:** Manifest parser, framing reader, every Protocol Buffers message handler, path resolver, action parameter validator, join and enrolment request parsers.

---

## 13. Known risks and limits

- **Android background limits:** the phone is reachable most of the time, not always.
- **Google Play Services:** push wake needs FCM, so phones without Play Services cannot be woken.
- **Foreground service rules:** types and time limits change between Android versions. Recheck the documentation in Phase 3.
- **Tailscale dependency:** free for personal, non-commercial use and limited in users. A campus network may force slower relayed paths.
- **Hub on a campus laptop:** campus rules, Wi-Fi login expiry, power cuts, single machine. While the hub is down, new joins and manifest changes stall.
- **Lock password:** the salt and parameters are in the manifest, so someone holding the manifest could guess a weak lock password offline and destroy the group. The loss is the group, not file data. Require a long passphrase.
- **Emergency key:** whoever holds it can take over the group after the delay. Keep it offline.
- **Stolen unlocked admin phone:** biometric on every admin signature reduces but does not remove the risk.
- **Delayed revocation and lock:** offline devices learn late. The recovery delay is best-effort.
- **Android storage providers:** rename and free-space behaviour varies by provider.
- **Unreviewed code:** the first implementation has had no outside review. Do not expose it to strangers.

---

## 14. Open decisions

| ID | Question | Default | Decide by |
|---|---|---|---|
| D1 | Share the Go core with Android through `gomobile`, or implement the protocol in Kotlin with shared test vectors? | Try `gomobile` in the Phase 0 spike | End of phase 0 |
| D1b | How does Go use the Android Keystore identity key? | A Go `crypto.Signer` that calls back into Kotlin | End of phase 0 |
| D2 | Protocol Buffers or CBOR | Protocol Buffers | Before phase 1 |
| D3 | Hub database | SQLite | Before phase 1 |
| D5 | Terminal transcript recording | Off by default | Phase 5 |
| D6 | Recovery delay | 1 hour, adjustable up to 24 hours | Phase 5b |
| D7 | Why Tailscale felt slow | Diagnose with `netcheck` and `status` | Phase 0 |
| D8 | Windows agent, screen view, own relay | Deferred | After phase 5 |
| D9 | Android UI: native Kotlin, or Flutter UI with Kotlin platform channels | **Native Kotlin** (recommended: avoids 3rd runtime, matches Keystore/SAF/FCM/S15) | Before phase 0 ends |
| D10 | Admin role on Linux, with a passphrase-protected admin key | Deferred. Admins are Android only in v1 | After phase 5 |
| D11 | Android foreground service type | Chosen in Phase 3 after reading current Android docs | Phase 3 |
| D12 | Android QUIC stack if `gomobile` is not used | Decided with D1 | End of phase 0 |

---

## 15. Later phases (not part of this build)

- **Phase 6, own server and relay:** replaces Tailscale. Oracle Always Free was considered: it is free, but Oracle may reclaim instances that stay idle for a week and offers no uptime guarantee. Build the relay as one binary plus a config file so it can move to a paid VPS. Headscale is a middle option.
- **Phase 7, Windows agent:** service install, code signing, antivirus warnings.
- **Phase 8, phone screen view:** Android screen capture with hardware encoding, consent every session, view-only first. Remote control is much harder because Android blocks input injection by normal apps.
- **Hooks already in this spec:** the `Transport` interface, typed streams with reserved type `0x05`, per-capability permissions with reserved screen capabilities.
- **Rules for screen features:** on-device consent each session, a visible indicator, every session logged, and QUIC datagrams or WebRTC for video rather than reliable streams.

---

## 16. Final handoff checklist for the builder

Before reporting a phase complete, state: what was built; which acceptance tests ran and their actual output; which security requirements were touched; what is known to be missing; which decisions were recorded. Never say done without evidence. If any rule in section 0 was bent, say so.

---

## Appendix A. v0.1 → v0.2 review findings

*Status: Accepted means applied as proposed. Adjusted means applied with a change.*

| # | Finding | Status | Where |
|---|---|---|---|
| 1 | Biometric-gated Keystore key cannot do background TLS | Accepted. Separate identity key (no biometric) and admin key (biometric per use). Signer bridge tested in Phase 0 | 4.1, 4.3, 6.10, 10 |
| 2 | Hub transport and endpoints unauthenticated | Adjusted. Pinned TLS plus signed requests, with hub-issued nonces | 3, 4.3, 5.5 |
| 3 | Destroy cannot spread after wipe; `lock.pub` scope; `group_id` bytes | Accepted. Forward on open sessions before wiping, hub holds tombstones, current-manifest `lock.pub`, 16 raw bytes | 5.2, 6.8 |
| 4 | Android SAF storage vs POSIX paths and rename | Accepted with caveat. Write `.part` inside tree via seekable descriptor, rename with `DocumentsContract`. Linux uses `openat2` | 6.5, 10 |
| 5 | Canonical key, signature, Device ID and join-code encodings | Accepted. Device ID hashes `alg` name, `:` byte and key | 4.2 |
| 6 | Headless enrolment contradicts QR and hub flow | Accepted. Enrolment offers and 8-word fingerprints | 5.4, 6.3 |
| 7 | Emergency-key derivation and Rule 2 | Accepted. BIP-39 encoding only, HKDF derives key, rule 2 reworded | 0, 4.3 |
| 8 | `RecoveryCancel` format and version collision | Accepted. Admin-signed manifest at same version cancels pending recovery; recovery carries new `recovery_pub` | 5.2, 6.9 |
| 9 | Manifest catch-up and new-device bootstrap | Accepted. Sequential fetch, polling, one refresh for unknown peers | 5.3 |
| 10 | Permission defaults vs S5; overwrite; confirm flags | Accepted. Presence only, `files.overwrite` added, confirm flags removed, local shell opt-in | 5.1, 7 |
| 11 | Framing, size limits, `List` paging | Accepted | 3, 6.5 |
| 12 | Argon2id parameter bounds | Adjusted. Memory capped at 128 MiB | 4.3, 5.2 |
| 13 | Rule 8 forbids showing or sending join tokens | Accepted | 0 |
| 14 | Manifest `state` values | Accepted. `state` is always `active` | 5.1, 6.4 |
| 15 | Certificate validity and device clocks | Accepted | 4.3 |
| 16 | Android 15 foreground service limit and FCM dependency | Accepted. Avoid `dataSync` (6h limit); choose type in Phase 3 | 6.10, 13, D11 |
| 17 | Rate-limit counters deleted with expired rows | Accepted | 5.4, S11 |
| 18 | Action process groups, output cap, RE2, shell opt-in | Accepted | 6.6, 6.7 |
| 19 | Audit rotation and paging | Accepted | 6.11 |
| 20 | 1 GB test before chunking exists | Accepted. 200 MB in phases 0 and 2, 1 GB on LAN, 1 and 5 GB in phase 4 | 10 |
| 21 | Dependency pinning and Android vulnerability scanning | Accepted | 0, 9, S15 |
| E | Empty workspace, missing tools, Windows host, Flutter vs Kotlin | Not spec errors. Handled by setup checks and D9 | 2, 11.1, 14 |
| N | Admin role limited to Android in v1 so admin key can require biometrics | Added | 2, D10 |

---

## Appendix B. v0.2 → v0.2.1 updates & session findings

| ID | Change / New Info | Where |
|---|---|---|
| B1 | Added Hub endpoint `Submit recovery manifest` (for holder of `recovery_pub`, rate-limited) + abuse test | 5.5, 12 |
| B2 | Authenticated `Poll enrolment offer` with offer's `identity_key` + nonce, followed by member-signed `Get manifest chain`; added IP cap & abuse test | 5.4, 5.5, 6.3, 12 |
| B3 | Added `kind` and `status (active \| pending_recovery)` to `manifests` SQLite table + atomic replacement rule | 5.4 |
| B4 | Fixed used-invite race on QR Join: `Get manifest chain` uses member-signed request; enforced `UNIQUE(token_hash)` on `join_requests` + abuse test | 5.4, 5.5, 6.2, 12 |
| B5 | Aligned `hub_pin` and Hub `Fingerprint words` to both hash `alg_utf8 \|\| 0x3A \|\| pubkey_bytes`, specifying Hub `ed25519`/`p256` key | 3, 4.2, 4.3, 5.1 |
| B6 | Delimited Hub request signing bytes with `0x0A` (`\n`) and raw byte lengths for nonce and body SHA-256 | 5.5 |
| B7 | Added `overwrite` parameter to `WriteBegin`, `List("", ...)` root-alias rule, Android SAF `overwrite` delete/replace note, and v1 Android-only recovery note | 6.5, 6.9 |
| D9 | Recorded Native Kotlin (Jetpack Compose) recommendation for Android UI | 2, 11.1, 14 |
## Appendix C. v0.2.1 → v0.3 (Windows + Linux First)

| ID | Change | Where |
|---|---|---|
| C1 | Moved **Windows** (`meshagent`, `meshctl`, `meshhub`) into v1 Phases 0–5 alongside **Linux**; deferred **Android app** to Phase 6a | 1, 2, 10, 15 |
| C2 | Enabled **Admin role on Windows & Linux** in v1 using a passphrase/OS-keyring-protected `admin_key` (updating D10) | 2, 4.1, 6.9, 14 |
| C3 | Added **Windows `Storage`** (`storage_windows.go`: block reparse points/junctions/UNC, `GetDiskFreeSpaceExW`), **Windows Job Objects** for action timeouts, and **Windows owner-only ACLs** for key storage | 4.1, 6.5, 6.6 |

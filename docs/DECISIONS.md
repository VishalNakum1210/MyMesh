# Architectural Decisions

Recorded per [SPEC.md](SPEC.md) Sections 0, 11.1, and 14.

| ID | Decision | Choice | Rationale | Date |
|---|---|---|---|---|
| **D1 / D9 / D12** | Android UI & `core/` integration | Deferred to Phase 6a (after Windows + Linux v1). When built: Native Kotlin (Jetpack Compose) + `gomobile` spike | Focusing on native Windows + Linux first avoids `gomobile`/Keystore/SAF/FCM complexity until the core QUIC mesh is proven | 2026-12-09 |
| **D2** | Wire serialization | Protocol Buffers (`proto/`) | Strict typed schemas shared across Go binaries and future Kotlin client | 2026-12-09 |
| **D3** | Hub database | SQLite | Zero-cost, single-file DB for `meshhub` | 2026-12-09 |
| **D10** | Admin role on Windows & Linux | **Enabled in v1** (passphrase/OS-keyring protected `admin_key`) | Required because Windows + Linux are built before Android; keeps identity key and admin key strictly separated (S22) | 2026-12-09 |
| **V0.3 Scope** | Initial target platforms | **Native Windows + Linux** (`*_linux.go`, `*_windows.go`) | Runs natively on user's Windows PC + Linux laptop without WSL2/VM; Windows `Storage` + Job Objects added alongside Linux `openat2` + `Setpgid` | 2026-12-09 |
| **Desktop GUI** | Native Go GUI library | **`gioui.org v0.10.3`** (pure Go, zero CGO) | Replaces Edge `--app` (~400 MB RAM) with a standalone native window (~30–60 MB RAM) on Windows & Linux | 2026-12-09 |

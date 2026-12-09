package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationDenyByDefault(t *testing.T) {
	m := &Manifest{
		V:     1,
		State: ManifestStateActive,
		Devices: []ManifestDevice{
			{ID: "admin1", Role: "admin"},
			{ID: "devA", Role: "member"},
			{ID: "devB", Role: "member"},
		},
		Permissions: []PermissionRule{
			{
				Target:       "devB",
				Source:       "devA",
				Capabilities: []string{CapFilesList, CapFilesRead},
				RootAliases:  []string{"docs"},
			},
		},
	}

	if Authorize(m, "devA", "devB", "unknown.cap", "docs") {
		t.Fatal("unknown capability must be denied")
	}
	if !Authorize(m, "devA", "devB", CapPresence, "") {
		t.Fatal("presence should be granted to all members")
	}
	if !Authorize(m, "devA", "devB", CapFilesList, "docs") || !Authorize(m, "devA", "devB", CapFilesRead, "docs") {
		t.Fatal("expected devA to have list/read on docs")
	}
	if Authorize(m, "devA", "devB", CapFilesRead, "secrets") {
		t.Fatal("expected devA to be denied on ungranted root 'secrets'")
	}
	if Authorize(m, "devA", "devB", CapFilesWrite, "docs") {
		t.Fatal("expected devA to be denied files.write")
	}
	if Authorize(m, "devA", "devB", CapAuditRead, "") {
		t.Fatal("expected non-admin devA to be denied audit.read")
	}
	if !Authorize(m, "admin1", "devB", CapAuditRead, "") {
		t.Fatal("expected admin1 to be allowed audit.read")
	}
}

func TestPathTraversalAndSymlinkProtection(t *testing.T) {
	tmp := t.TempDir()
	rootDir := filepath.Join(tmp, "docs")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "hidden.part"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := NewLocalStorage(map[string]string{"docs": rootDir})
	if err != nil {
		t.Fatal(err)
	}

	// .part files must not appear in List and must be denied on OpenRead/Stat.
	entries, _, err := st.List("docs", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "hello.txt" {
		t.Fatalf("unexpected List entries: %+v", entries)
	}
	if _, _, err := st.OpenRead("docs/hidden.part"); err == nil {
		t.Fatal("expected .part file OpenRead to be denied")
	}

	// Traversal, absolute paths, NUL bytes, backslashes, and >255-byte names must be denied.
	badPaths := []string{
		"../outside/secret.txt",
		"docs/../outside/secret.txt",
		"/etc/passwd",
		`C:\Windows\win.ini`,
		`docs\hello.txt`,
		"docs/bad\x00name",
		"docs/" + strings.Repeat("a", 256),
	}
	for _, bp := range badPaths {
		if _, _, err := st.OpenRead(bp); err == nil {
			t.Fatalf("expected OpenRead(%q) to be denied", bp)
		}
	}

	// Symlink escaping root must be denied (if OS allows creating symlinks here).
	linkPath := filepath.Join(rootDir, "escape")
	if err := os.Symlink(filepath.Join(outsideDir, "secret.txt"), linkPath); err == nil {
		if _, _, err := st.OpenRead("docs/escape"); err == nil {
			t.Fatal("expected symlink outside root to be denied")
		}
	}

	if free, err := st.FreeSpaceBytes("docs"); err != nil || free == 0 {
		t.Fatalf("FreeSpaceBytes: (%d, %v)", free, err)
	}
}

func TestAuditLogRotationAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	al, err := NewAuditLogger(logPath, 250) // small threshold to force rotation
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		if err := al.Log("ctrl1", CapFilesRead, "docs/file.txt", "ok"); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	if err := VerifyAuditChain(logPath); err != nil {
		t.Fatalf("VerifyAuditChain failed on valid rotated log: %v", err)
	}
	entries, _, err := al.ReadPaged(0, 100)
	if err != nil || len(entries) != 6 {
		t.Fatalf("ReadPaged: got %d entries, err=%v", len(entries), err)
	}

	// Tamper with a rotated file and verify chain break is detected.
	rotFiles, _ := filepath.Glob(logPath + ".*")
	if len(rotFiles) == 0 {
		t.Fatal("expected at least one rotated audit file")
	}
	orig, _ := os.ReadFile(rotFiles[0])
	tampered := bytes.Replace(orig, []byte(`"ok"`), []byte(`"denied"`), 1)
	if err := os.WriteFile(rotFiles[0], tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuditChain(logPath); err == nil {
		t.Fatal("expected VerifyAuditChain to detect tampering")
	}
}

func TestQUICFilesListAndDownloadWithAudit(t *testing.T) {
	targetID, _ := GenerateIdentity(AlgEd25519)
	allowedCtrlID, _ := GenerateIdentity(AlgP256)
	deniedCtrlID, _ := GenerateIdentity(AlgEd25519)

	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs")
	if err := os.MkdirAll(docsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, Phase0ChunkSize+42000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "report.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	m := &Manifest{
		V:     1,
		State: ManifestStateActive,
		Devices: []ManifestDevice{
			{ID: targetID.DeviceID, Role: "member"},
			{ID: allowedCtrlID.DeviceID, Role: "member"},
			{ID: deniedCtrlID.DeviceID, Role: "member"},
		},
		Permissions: []PermissionRule{
			{
				Target:       targetID.DeviceID,
				Source:       allowedCtrlID.DeviceID,
				Capabilities: []string{CapFilesList, CapFilesRead},
				RootAliases:  []string{"docs"},
			},
		},
	}

	st, err := NewLocalStorage(map[string]string{"docs": docsDir})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(tmp, "audit.log")
	al, err := NewAuditLogger(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs := NewFileServer(targetID.DeviceID, m, st, al)

	srvTLS, _ := MutualTLSConfig(targetID, PeerSetFromManifest(m))
	srvTr, _ := NewQUICTransport(srvTLS)
	defer srvTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ln, err := srvTr.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func(c Conn) {
				defer c.Close()
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					stype, err := ReadStreamHeader(s)
					if err != nil || stype != StreamFiles {
						s.Reset(1)
						continue
					}
					fs.HandleStream(c, s)
				}
			}(conn)
		}
	}()

	// 1. Allowed controller lists and downloads report.bin.
	okTLS, _ := MutualTLSConfig(allowedCtrlID, PeerSetFromManifest(m))
	okTr, _ := NewQUICTransport(okTLS)
	defer okTr.Close()
	okConn, err := okTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer okConn.Close()

	entries, _, err := RemoteList(ctx, okConn, "docs", 0, 100)
	if err != nil || len(entries) != 1 || entries[0].Name != "report.bin" {
		t.Fatalf("RemoteList: (%+v, %v)", entries, err)
	}
	dlPath := filepath.Join(tmp, "dl", "report.bin")
	n, gotHex, err := RemoteDownload(ctx, okConn, "docs/report.bin", dlPath)
	if err != nil || n != int64(len(payload)) || gotHex != wantHex {
		t.Fatalf("RemoteDownload: n=%d hex=%s err=%v", n, gotHex, err)
	}

	// 2. Denied controller receives generic error and denial is audited.
	denyTLS, _ := MutualTLSConfig(deniedCtrlID, PeerSetFromManifest(m))
	denyTr, _ := NewQUICTransport(denyTLS)
	defer denyTr.Close()
	denyConn, err := denyTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer denyConn.Close()

	if _, _, err := RemoteList(ctx, denyConn, "docs", 0, 100); err == nil || err.Error() != genericDeniedErr {
		t.Fatalf("expected generic %q error, got %v", genericDeniedErr, err)
	}

	auditEntries, _, err := al.ReadPaged(0, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundDenied := false
	for _, ae := range auditEntries {
		if ae.ControllerID == deniedCtrlID.DeviceID && ae.Result == "denied" {
			foundDenied = true
		}
	}
	if !foundDenied {
		t.Fatal("expected denied request to be recorded in audit log")
	}
}

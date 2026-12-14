package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResumableChunkedUploadOverwriteAndLimits(t *testing.T) {
	targetID, _ := GenerateIdentity(AlgEd25519)
	ctrlID, _ := GenerateIdentity(AlgP256)

	tmp := t.TempDir()
	uploadDir := filepath.Join(tmp, "uploads")
	if err := os.MkdirAll(uploadDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploadDir, "existing.txt"), []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(uploadDir, "adir"), 0o750); err != nil {
		t.Fatal(err)
	}

	// Grant files.write (WITHOUT files.overwrite) on "uploads".
	m := &Manifest{
		V:     1,
		State: ManifestStateActive,
		Devices: []ManifestDevice{
			{ID: targetID.DeviceID, Role: "member"},
			{ID: ctrlID.DeviceID, Role: "member"},
		},
		Permissions: []PermissionRule{
			{
				Target:       targetID.DeviceID,
				Source:       ctrlID.DeviceID,
				Capabilities: []string{CapFilesList, CapFilesRead, CapFilesWrite},
				RootAliases:  []string{"uploads"},
			},
		},
	}

	st, err := NewLocalStorage(map[string]string{"uploads": uploadDir})
	if err != nil {
		t.Fatal(err)
	}
	// Overwriting directory or existing file without overwrite=true must fail at Storage level too.
	if _, err := st.PrepareWrite("uploads/adir", 10, true); err == nil {
		t.Fatal("expected overwriting a directory to fail")
	}
	if _, err := st.PrepareWrite("uploads/existing.txt", 10, false); err == nil {
		t.Fatal("expected overwriting existing file with overwrite=false to fail")
	}
	// Free-space check: requesting impossibly huge size must fail with ErrNoSpace.
	if _, err := st.PrepareWrite("uploads/huge.bin", ^uint64(0), false); err == nil {
		t.Fatal("expected ErrNoSpace for absurdly large file")
	}

	fs := NewFileServer(targetID.DeviceID, m, st, nil)
	srvTLS, _ := MutualTLSConfig(targetID, PeerSetFromManifest(m))
	srvTr, _ := NewQUICTransport(srvTLS)
	defer srvTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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

	cliTLS, _ := MutualTLSConfig(ctrlID, PeerSetFromManifest(m))
	cliTr, _ := NewQUICTransport(cliTLS)
	defer cliTr.Close()
	conn, err := cliTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Create a 3-chunk source file (using MinChunkSize = 256 KiB -> 600 KiB = 3 chunks).
	srcPath := filepath.Join(tmp, "src.bin")
	payload := make([]byte, (2*int(MinChunkSize))+50000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Overwrite without files.overwrite grant must be denied.
	if _, err := RemoteUpload(ctx, conn, srcPath, "uploads/existing.txt", MinChunkSize, true, 0); err == nil {
		t.Fatal("expected overwrite without files.overwrite grant to fail")
	}

	// 2. Simulated disconnect after 2 chunks -> resume must send only the remaining 1 chunk.
	sent1, err := RemoteUpload(ctx, conn, srcPath, "uploads/resumed.bin", MinChunkSize, false, 2)
	if err == nil || sent1 != 2 {
		t.Fatalf("expected simulated disconnect after 2 chunks, got sent=%d err=%v", sent1, err)
	}
	// .part must still be hidden from List.
	entries, _, err := st.List("uploads", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if isHiddenPartFile(e.Name) {
			t.Fatalf("hidden file %q leaked in List", e.Name)
		}
	}

	sent2, err := RemoteUpload(ctx, conn, srcPath, "uploads/resumed.bin", MinChunkSize, false, 0)
	if err != nil || sent2 != 1 {
		t.Fatalf("expected resume to send only 1 remaining chunk, got sent=%d err=%v", sent2, err)
	}

	got, err := os.ReadFile(filepath.Join(uploadDir, "resumed.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed file mismatch: err=%v", err)
	}

	// 3. Enforce max 4 concurrent transfers per peer.
	for range MaxConcurrentPeer {
		if !fs.acquireTransferSlot(ctrlID.DeviceID) {
			t.Fatal("expected acquireTransferSlot to succeed within limit")
		}
	}
	if fs.acquireTransferSlot(ctrlID.DeviceID) {
		t.Fatal("expected 5th concurrent transfer for same peer to be rejected")
	}
	for range MaxConcurrentPeer {
		fs.releaseTransferSlot(ctrlID.DeviceID)
	}
	_ = hex.EncodeToString(nil)
}

func TestDefaultActionDefs(t *testing.T) {
	defs := DefaultActionDefs()
	want := map[string]bool{"disk": false, "uptime": false, "memory": false, "status": false, "ip": false}
	for _, d := range defs {
		if _, ok := want[d.ID]; ok {
			want[d.ID] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("missing default action %q", k)
		}
	}
	if _, err := NewActionRunner("self", &Manifest{}, defs, nil); err != nil {
		t.Fatalf("NewActionRunner(DefaultActionDefs): %v", err)
	}
}

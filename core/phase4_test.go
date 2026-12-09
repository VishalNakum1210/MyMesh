package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCorruptedChunkRetryAndPersistentParallelQueue(t *testing.T) {
	targetID, _ := GenerateIdentity(AlgEd25519)
	ctrlID, _ := GenerateIdentity(AlgP256)

	tmp := t.TempDir()
	uploadDir := filepath.Join(tmp, "uploads")
	if err := os.MkdirAll(uploadDir, 0o750); err != nil {
		t.Fatal(err)
	}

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
	peerAddr := ln.Addr().String()

	serveLoop := func(curLn Listener) {
		for {
			conn, err := curLn.Accept(ctx)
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
	}
	go serveLoop(ln)

	cliTLS, _ := MutualTLSConfig(ctrlID, PeerSetFromManifest(m))
	cliTr, _ := NewQUICTransport(cliTLS)
	defer cliTr.Close()

	// 1. Corrupted chunk is detected and automatically retried cleanly.
	src1 := filepath.Join(tmp, "corrupt_retry.bin")
	data1 := make([]byte, int(MinChunkSize)+10000)
	_, _ = rand.Read(data1)
	_ = os.WriteFile(src1, data1, 0o600)

	conn, err := cliTr.Dial(ctx, peerAddr)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := false
	sent, err := remoteUpload(ctx, conn, src1, "uploads/corrupt_retry.bin", MinChunkSize, false, 0, func(idx uint32, chunk []byte) []byte {
		if idx == 0 && !corrupted {
			corrupted = true
			bad := append([]byte(nil), chunk...)
			bad[0] ^= 0xFF
			return bad
		}
		return chunk
	})
	_ = conn.Close()
	if err != nil || !corrupted || sent != 2 {
		t.Fatalf("expected corrupted chunk retry to succeed, got sent=%d corrupted=%v err=%v", sent, corrupted, err)
	}
	got1, err := os.ReadFile(filepath.Join(uploadDir, "corrupt_retry.bin"))
	if err != nil || !bytes.Equal(got1, data1) {
		t.Fatalf("corrupt_retry.bin content mismatch: err=%v", err)
	}

	// 2. Persistent queue + parallel transfers + simulated agent restart & reconnect backoff.
	_ = ln.Close() // Stop listener temporarily to force reconnect backoff.
	srcA := filepath.Join(tmp, "a.bin")
	srcB := filepath.Join(tmp, "b.bin")
	dataA := make([]byte, int(MinChunkSize)+1234)
	dataB := make([]byte, int(MinChunkSize)+5678)
	_, _ = rand.Read(dataA)
	_, _ = rand.Read(dataB)
	_ = os.WriteFile(srcA, dataA, 0o600)
	_ = os.WriteFile(srcB, dataB, 0o600)

	qPath := filepath.Join(tmp, "queue.json")
	q1, err := NewTransferQueue(qPath, cliTr, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q1.Enqueue(TransferJob{Direction: "upload", PeerAddr: peerAddr, LocalPath: srcA, RemotePath: "uploads/a.bin", ChunkSize: MinChunkSize}); err != nil {
		t.Fatal(err)
	}
	if _, err := q1.Enqueue(TransferJob{Direction: "upload", PeerAddr: peerAddr, LocalPath: srcB, RemotePath: "uploads/b.bin", ChunkSize: MinChunkSize}); err != nil {
		t.Fatal(err)
	}

	// Reload queue from disk to prove persistence before running.
	q2, err := NewTransferQueue(qPath, cliTr, 2)
	if err != nil || len(q2.Jobs()) != 2 {
		t.Fatalf("reloaded queue mismatch: %v", err)
	}

	// Restart listener after 250ms while q2.Run is backing off & reconnecting.
	go func() {
		time.Sleep(250 * time.Millisecond)
		ln2, err := srvTr.Listen(ctx, peerAddr)
		if err == nil {
			go serveLoop(ln2)
		}
	}()

	if err := q2.Run(ctx); err != nil {
		t.Fatalf("q2.Run: %v", err)
	}
	for _, j := range q2.Jobs() {
		if j.Status != JobDone {
			t.Fatalf("expected job %s done, got %s (%s)", j.RemotePath, j.Status, j.Error)
		}
	}
	gotA, _ := os.ReadFile(filepath.Join(uploadDir, "a.bin"))
	gotB, _ := os.ReadFile(filepath.Join(uploadDir, "b.bin"))
	if !bytes.Equal(gotA, dataA) || !bytes.Equal(gotB, dataB) {
		t.Fatal("parallel queue uploaded files mismatch")
	}
}

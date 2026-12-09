package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateIdentityAndDeviceID(t *testing.T) {
	for _, alg := range []string{AlgEd25519, AlgP256} {
		id, err := GenerateIdentity(alg)
		if err != nil {
			t.Fatalf("GenerateIdentity(%s): %v", alg, err)
		}
		if id.Alg != alg {
			t.Fatalf("got alg %q, want %q", id.Alg, alg)
		}
		if len(id.DeviceID) != 64 {
			t.Fatalf("got DeviceID len %d, want 64", len(id.DeviceID))
		}
		if got := ComputeDeviceID(id.Alg, id.PubBytes); got != id.DeviceID {
			t.Fatalf("ComputeDeviceID mismatch: %s != %s", got, id.DeviceID)
		}
	}
	if _, err := GenerateIdentity("rsa"); err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

func TestFramingValidation(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteStreamHeader(&buf, StreamFiles); err != nil {
		t.Fatalf("WriteStreamHeader: %v", err)
	}
	stype, err := ReadStreamHeader(&buf)
	if err != nil || stype != StreamFiles {
		t.Fatalf("ReadStreamHeader: got (%x, %v), want (%x, nil)", stype, err, StreamFiles)
	}

	// Unknown stream type must fail.
	if _, err := ReadStreamHeader(bytes.NewReader([]byte{0x7f, ProtoVersion})); !errors.Is(err, ErrUnknownStreamType) {
		t.Fatalf("expected ErrUnknownStreamType, got %v", err)
	}
	// Unsupported protocol version must fail.
	if _, err := ReadStreamHeader(bytes.NewReader([]byte{StreamControl, 0x02})); !errors.Is(err, ErrUnsupportedProto) {
		t.Fatalf("expected ErrUnsupportedProto, got %v", err)
	}
	// Oversized frame must be rejected before allocating.
	var oversized [4]byte
	binary.BigEndian.PutUint32(oversized[:], MaxControlFrameBytes+1)
	if _, err := ReadFrame(bytes.NewReader(oversized[:]), MaxControlFrameBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestValidateBaseFileName(t *testing.T) {
	valid := []string{"hello.txt", "archive.tar.gz", "a"}
	for _, name := range valid {
		if err := ValidateBaseFileName(name); err != nil {
			t.Fatalf("ValidateBaseFileName(%q) unexpected error: %v", name, err)
		}
	}
	invalid := []string{"", ".", "..", "../secret", "dir/file", `dir\file`, "bad\x00name", string(bytes.Repeat([]byte{'a'}, 256))}
	for _, name := range invalid {
		if err := ValidateBaseFileName(name); err == nil {
			t.Fatalf("ValidateBaseFileName(%q) expected error, got nil", name)
		}
	}
}

func TestQUICMutualTLSFileTransferAndUnknownKeyRejection(t *testing.T) {
	serverID, err := GenerateIdentity(AlgEd25519)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	clientID, err := GenerateIdentity(AlgP256)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	rogueID, err := GenerateIdentity(AlgEd25519)
	if err != nil {
		t.Fatalf("rogue key: %v", err)
	}

	srvTLS, err := MutualTLSConfig(serverID, NewPeerSet(clientID.DeviceID))
	if err != nil {
		t.Fatalf("srvTLS: %v", err)
	}
	srvTr, err := NewQUICTransport(srvTLS)
	if err != nil {
		t.Fatalf("srvTr: %v", err)
	}
	defer srvTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ln, err := srvTr.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// 1a. Rogue client with unknown key cannot open/use a session (server rejects client cert in TLS 1.3).
	rogueTLS, err := MutualTLSConfig(rogueID, NewPeerSet(serverID.DeviceID))
	if err != nil {
		t.Fatalf("rogueTLS: %v", err)
	}
	rogueTr, err := NewQUICTransport(rogueTLS)
	if err != nil {
		t.Fatalf("rogueTr: %v", err)
	}
	defer rogueTr.Close()

	rogueCtx, rogueCancel := context.WithTimeout(ctx, 3*time.Second)
	defer rogueCancel()
	if rc, err := rogueTr.Dial(rogueCtx, ln.Addr().String()); err == nil {
		defer rc.Close()
		s, serr := rc.OpenStreamSync(rogueCtx)
		if serr == nil {
			_, serr = ReadFrame(s, MaxControlFrameBytes)
		}
		if serr == nil {
			t.Fatal("expected rogue client with unknown key to be rejected")
		}
	}

	// 1b. Rogue server with unknown key is rejected by legitimate client during Dial.
	rogueSrvTLS, err := MutualTLSConfig(rogueID, NewPeerSet(clientID.DeviceID))
	if err != nil {
		t.Fatalf("rogueSrvTLS: %v", err)
	}
	rogueSrvTr, err := NewQUICTransport(rogueSrvTLS)
	if err != nil {
		t.Fatalf("rogueSrvTr: %v", err)
	}
	defer rogueSrvTr.Close()
	rogueLn, err := rogueSrvTr.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("rogue Listen: %v", err)
	}
	defer rogueLn.Close()

	cliProbeTLS, err := MutualTLSConfig(clientID, NewPeerSet(serverID.DeviceID))
	if err != nil {
		t.Fatalf("cliProbeTLS: %v", err)
	}
	cliProbeTr, err := NewQUICTransport(cliProbeTLS)
	if err != nil {
		t.Fatalf("cliProbeTr: %v", err)
	}
	defer cliProbeTr.Close()
	if _, err := cliProbeTr.Dial(rogueCtx, rogueLn.Addr().String()); err == nil {
		t.Fatal("expected rogue server with unknown key to be rejected during Dial")
	}

	// 2. Authorized peer transfers >1 MiB multi-chunk file with matching SHA-256.
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "payload.bin")
	payload := make([]byte, Phase0ChunkSize+12345)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	outDir := filepath.Join(tmpDir, "out")
	recvErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			recvErrCh <- err
			return
		}
		defer conn.Close()
		res, err := ReceiveFileStream(ctx, conn, outDir)
		if err != nil {
			recvErrCh <- err
			return
		}
		if res.SHA256 != wantHex || res.Size != uint64(len(payload)) {
			recvErrCh <- errors.New("receiver result mismatch")
			return
		}
		recvErrCh <- nil
	}()

	cliTLS, err := MutualTLSConfig(clientID, NewPeerSet(serverID.DeviceID))
	if err != nil {
		t.Fatalf("cliTLS: %v", err)
	}
	cliTr, err := NewQUICTransport(cliTLS)
	if err != nil {
		t.Fatalf("cliTr: %v", err)
	}
	defer cliTr.Close()

	conn, err := cliTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	res, err := SendFileStream(ctx, conn, srcPath)
	if err != nil {
		t.Fatalf("SendFileStream: %v", err)
	}
	if res.SHA256 != wantHex {
		t.Fatalf("sender sha256 = %s, want %s", res.SHA256, wantHex)
	}
	if err := <-recvErrCh; err != nil {
		t.Fatalf("ReceiveFileStream: %v", err)
	}

	gotBytes, err := os.ReadFile(filepath.Join(outDir, "payload.bin"))
	if err != nil {
		t.Fatalf("read received file: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("received file bytes differ from source")
	}
	if _, err := os.Stat(filepath.Join(outDir, "payload.bin.part")); !os.IsNotExist(err) {
		t.Fatalf("expected .part file to be removed, stat err = %v", err)
	}
}

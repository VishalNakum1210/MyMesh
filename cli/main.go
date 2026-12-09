package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"mymesh/core"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "phase0-keygen":
		err = cmdKeygen(os.Args[2:])
	case "phase0-recv":
		err = cmdRecv(os.Args[2:])
	case "phase0-send":
		err = cmdSend(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: meshctl <phase0-keygen|phase0-recv|phase0-send> [flags]")
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("phase0-keygen", flag.ContinueOnError)
	outPath := fs.String("out", "phase0.key", "path to write 0600 ed25519 seed hex")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		return err
	}
	priv, ok := id.Signer.(ed25519.PrivateKey)
	if !ok {
		return errors.New("unexpected signer type")
	}
	if err := os.WriteFile(*outPath, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote key to %s\ndevice_id=%s\n", *outPath, id.DeviceID)
	return nil
}

func loadKeyFile(path string) (*core.Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("invalid key hex: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid seed length: %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return core.NewIdentityFromSigner(core.AlgEd25519, priv)
}

func cmdRecv(args []string) error {
	fs := flag.NewFlagSet("phase0-recv", flag.ContinueOnError)
	keyPath := fs.String("key", "recv.key", "path to local key file")
	listenAddr := fs.String("listen", ":9443", "UDP listen address")
	peerID := fs.String("peer", "", "allowed peer Device ID (64 hex chars)")
	outDir := fs.String("out", "./received", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peerID == "" {
		return errors.New("--peer is required")
	}
	id, err := loadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	tlsConf, err := core.MutualTLSConfig(id, core.NewPeerSet(*peerID))
	if err != nil {
		return err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return err
	}
	defer tr.Close()

	ctx := context.Background()
	ln, err := tr.Listen(ctx, *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Printf("listening on %s as %s\n", ln.Addr(), id.DeviceID)

	conn, err := ln.Accept(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	res, err := core.ReceiveFileStream(ctx, conn, *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("received %s (%d bytes) sha256=%s from %s\n", res.Name, res.Size, res.SHA256, conn.PeerDeviceID())
	return nil
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("phase0-send", flag.ContinueOnError)
	keyPath := fs.String("key", "send.key", "path to local key file")
	addr := fs.String("addr", "", "peer host:port")
	peerID := fs.String("peer", "", "expected peer Device ID (64 hex chars)")
	filePath := fs.String("file", "", "file to send")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr == "" || *peerID == "" || *filePath == "" {
		return errors.New("--addr, --peer, and --file are required")
	}
	id, err := loadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	tlsConf, err := core.MutualTLSConfig(id, core.NewPeerSet(*peerID))
	if err != nil {
		return err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return err
	}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	conn, err := tr.Dial(ctx, *addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	res, err := core.SendFileStream(ctx, conn, *filePath)
	if err != nil {
		return err
	}
	fmt.Printf("sent %s (%d bytes) sha256=%s to %s\n", res.Name, res.Size, res.SHA256, conn.PeerDeviceID())
	return nil
}

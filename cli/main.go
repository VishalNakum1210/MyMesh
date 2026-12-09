package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mymesh/core"
)

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".mymesh"
	}
	return filepath.Join(home, ".mymesh")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "create-group":
		err = cmdCreateGroup(os.Args[2:])
	case "invite":
		err = cmdInvite(os.Args[2:])
	case "requests":
		err = cmdRequests(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "grant":
		err = cmdGrant(os.Args[2:])
	case "devices":
		err = cmdDevices(os.Args[2:])
	case "ls":
		err = cmdLS(os.Args[2:])
	case "pull":
		err = cmdPull(os.Args[2:])
	case "push":
		err = cmdPush(os.Args[2:])
	case "action":
		err = cmdAction(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "destroy":
		err = cmdDestroy(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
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
	fmt.Fprintln(os.Stderr, "usage: meshctl <ui|create-group|invite|requests|approve|grant|devices|ls|pull|push|action|audit|destroy|phase0-*> [flags]")
}

func loadState(dataDir string) (*core.Identity, *core.ManifestStore, *core.SignedManifest, *core.Manifest, error) {
	id, err := core.LoadIdentityKey(filepath.Join(dataDir, "identity.key"))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	store := core.NewManifestStore(filepath.Join(dataDir, "manifest.json"))
	sm, m, err := store.Load()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return id, store, sm, m, nil
}

func dialPeer(ctx context.Context, hc *core.HubClient, id *core.Identity, m *core.Manifest, peerSel string) (core.Conn, func(), error) {
	seen, err := hc.GetDevicesSeen(m.GroupID, id)
	if err != nil {
		return nil, nil, err
	}
	var targetID string
	for _, d := range m.Devices {
		if d.ID == peerSel || d.Name == peerSel {
			targetID = d.ID
			break
		}
	}
	if targetID == "" {
		return nil, nil, fmt.Errorf("peer %q not found in manifest", peerSel)
	}
	var addr string
	for _, s := range seen {
		if s.DeviceID == targetID {
			addr = s.AddrHint
			break
		}
	}
	if addr == "" {
		return nil, nil, fmt.Errorf("no address hint for peer %s (is meshagent running?)", peerSel)
	}
	tlsConf, err := core.MutualTLSConfig(id, core.PeerSetFromManifest(m))
	if err != nil {
		return nil, nil, err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return nil, nil, err
	}
	conn, err := tr.Dial(ctx, addr)
	if err != nil {
		_ = tr.Close()
		return nil, nil, err
	}
	return conn, func() { _ = conn.Close(); _ = tr.Close() }, nil
}

func cmdCreateGroup(args []string) error {
	fs := flag.NewFlagSet("create-group", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	hubPin := fs.String("hub-pin", "", "hub SHA-256 pin (64 hex chars)")
	name := fs.String("name", "", "this admin device name")
	adminPass := fs.String("pass", "", "admin key passphrase (min 12 chars)")
	lockPass := fs.String("lock-pass", "", "group lock passphrase (min 12 chars)")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hubAddr == "" || *hubPin == "" || *adminPass == "" || *lockPass == "" {
		return errors.New("--hub, --hub-pin, --pass, and --lock-pass are required")
	}
	if *name == "" {
		*name, _ = os.Hostname()
	}

	id, err := core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		return err
	}
	if err := core.SaveIdentityKey(filepath.Join(*dataDir, "identity.key"), id); err != nil {
		return err
	}
	admPub, admPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := core.SaveEncryptedAdminKey(filepath.Join(*dataDir, "admin.key"), admPriv, *adminPass); err != nil {
		return err
	}
	words, _, recPub, err := core.GenerateEmergencyKey()
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, err := core.DeriveLockKey(*lockPass, salt, core.DefaultArgon2Passes, core.DefaultArgon2MemoryKiB, core.DefaultArgon2Lanes)
	if err != nil {
		return err
	}
	gidBytes := make([]byte, 16)
	_, _ = rand.Read(gidBytes)
	groupID := hex.EncodeToString(gidBytes)

	m := core.Manifest{
		V:         1,
		GroupID:   groupID,
		Version:   1,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		State:     core.ManifestStateActive,
		Kind:      core.ManifestKindNormal,
		HubPin:    *hubPin,
		Devices: []core.ManifestDevice{{
			ID: id.DeviceID, Name: *name, IdentityPub: hex.EncodeToString(id.PubBytes),
			IdentityAlg: id.Alg, AdminPub: hex.EncodeToString(admPub), AdminAlg: core.AlgEd25519,
			Role: "admin", Platform: runtime.GOOS,
		}},
		Permissions: []core.PermissionRule{},
		RecoveryPub: hex.EncodeToString(recPub),
		Lock: core.LockConfig{
			Pub: hex.EncodeToString(lockPub), SaltHex: hex.EncodeToString(salt),
			MemoryKiB: core.DefaultArgon2MemoryKiB, Passes: core.DefaultArgon2Passes, Lanes: core.DefaultArgon2Lanes,
		},
	}
	payload, _ := json.Marshal(m)
	sig, err := core.SignManifestPayload(payload, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		return err
	}
	sm := &core.SignedManifest{Payload: payload, Signatures: []core.ManifestSignature{sig}}

	hc := core.NewHubClient(*hubAddr, *hubPin)
	if err := hc.CreateGroup(sm); err != nil {
		return err
	}
	store := core.NewManifestStore(filepath.Join(*dataDir, "manifest.json"))
	if _, _, err := store.AcceptChain([]*core.SignedManifest{sm}); err != nil {
		return err
	}
	fmt.Printf("group_id=%s\ndevice_id=%s\nEMERGENCY RECOVERY WORDS (write down offline, shown ONCE):\n%s\n", groupID, id.DeviceID, words)
	return nil
}

func cmdInvite(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	pass := fs.String("pass", "", "admin key passphrase")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(*dataDir, "admin.key"), *pass)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, m.HubPin)
	tok, err := hc.CreateInvite(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		return err
	}
	fmt.Printf("Run on new device:\nmeshagent join --hub %s --hub-pin %s --group %s --token %s\n", *hubAddr, m.HubPin, m.GroupID, tok)
	return nil
}

func cmdRequests(args []string) error {
	fs := flag.NewFlagSet("requests", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	pass := fs.String("pass", "", "admin key passphrase")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(*dataDir, "admin.key"), *pass)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, m.HubPin)
	reqs, err := hc.ListJoinRequests(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		return err
	}
	for _, r := range reqs {
		fmt.Printf("id=%s name=%s platform=%s code=%s status=%s\n", r.ID, r.Name, r.Platform, r.Code, r.Status)
	}
	return nil
}

func cmdApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	reqID := fs.String("req", "", "join request ID")
	pass := fs.String("pass", "", "admin key passphrase")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, store, sm, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(*dataDir, "admin.key"), *pass)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, m.HubPin)
	reqs, err := hc.ListJoinRequests(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		return err
	}
	var target *core.JoinRequestInfo
	for i := range reqs {
		if reqs[i].ID == *reqID && reqs[i].Status == "pending" {
			target = &reqs[i]
			break
		}
	}
	if target == nil {
		return errors.New("pending request not found")
	}
	if err := hc.ApproveJoinRequest(m.GroupID, *reqID, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		return err
	}
	pubBytes, _ := hex.DecodeString(target.NewIdentityPub)
	newDev := core.ManifestDevice{
		ID:          core.ComputeDeviceID(target.Alg, pubBytes),
		Name:        target.Name,
		IdentityPub: target.NewIdentityPub,
		IdentityAlg: target.Alg,
		Role:        "member",
		Platform:    target.Platform,
	}
	prevSum := sha256.Sum256(sm.Payload)
	nextM := *m
	nextM.Version = m.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	nextM.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	nextM.Devices = append(append([]core.ManifestDevice{}, m.Devices...), newDev)

	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, id.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := hc.PutManifest(m.GroupID, smNext, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		return err
	}
	if _, _, err := store.AcceptChain([]*core.SignedManifest{smNext}); err != nil {
		return err
	}
	fmt.Printf("approved %s (%s) in manifest v%d\n", newDev.Name, newDev.ID, nextM.Version)
	return nil
}

func cmdGrant(args []string) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	source := fs.String("source", "", "controller device ID")
	target := fs.String("target", "", "target device ID")
	caps := fs.String("caps", "", "comma-separated capabilities")
	roots := fs.String("roots", "", "comma-separated root aliases")
	pass := fs.String("pass", "", "admin key passphrase")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, store, sm, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(*dataDir, "admin.key"), *pass)
	if err != nil {
		return err
	}
	prevSum := sha256.Sum256(sm.Payload)
	nextM := *m
	nextM.Version = m.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	nextM.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	rule := core.PermissionRule{
		Target:       *target,
		Source:       *source,
		Capabilities: strings.Split(*caps, ","),
		RootAliases:  strings.Split(*roots, ","),
	}
	if *roots == "" {
		rule.RootAliases = nil
	}
	nextM.Permissions = append(append([]core.PermissionRule{}, m.Permissions...), rule)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, id.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}

	hc := core.NewHubClient(*hubAddr, m.HubPin)
	if err := hc.PutManifest(m.GroupID, smNext, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		return err
	}
	if _, _, err := store.AcceptChain([]*core.SignedManifest{smNext}); err != nil {
		return err
	}
	fmt.Printf("granted [%s] on [%s] -> manifest v%d\n", *caps, *roots, nextM.Version)
	return nil
}

func cmdDevices(args []string) error {
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, m.HubPin)
	seen, err := hc.GetDevicesSeen(m.GroupID, id)
	if err != nil {
		return err
	}
	seenMap := make(map[string]core.DeviceSeenInfo, len(seen))
	for _, s := range seen {
		seenMap[s.DeviceID] = s
	}
	for _, d := range m.Devices {
		status := "offline"
		addr := "-"
		if s, ok := seenMap[d.ID]; ok {
			addr = s.AddrHint
			if time.Since(time.Unix(s.LastSeen, 0)) < 2*time.Minute {
				status = "online"
			}
		}
		fmt.Printf("%-16s %-7s %-8s %-7s addr=%s id=%s\n", d.Name, d.Role, d.Platform, status, addr, d.ID)
	}
	return nil
}

func cmdLS(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	peer := fs.String("peer", "", "peer name or Device ID")
	vpath := fs.String("path", "", "virtual path (empty lists root aliases)")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(*hubAddr, m.HubPin), id, m, *peer)
	if err != nil {
		return err
	}
	defer done()
	entries, _, err := core.RemoteList(ctx, conn, *vpath, 0, 5000)
	if err != nil {
		return err
	}
	for _, e := range entries {
		kind := "file"
		if e.IsDir {
			kind = "dir "
		}
		fmt.Printf("%s %10d %s\n", kind, e.Size, e.Name)
	}
	return nil
}

func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	peer := fs.String("peer", "", "peer name or Device ID")
	remote := fs.String("remote", "", "remote virtual path")
	local := fs.String("local", "", "local destination path")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(*hubAddr, m.HubPin), id, m, *peer)
	if err != nil {
		return err
	}
	defer done()
	n, sum, err := core.RemoteDownload(ctx, conn, *remote, *local)
	if err != nil {
		return err
	}
	fmt.Printf("downloaded %d bytes sha256=%s -> %s\n", n, sum, *local)
	return nil
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	peer := fs.String("peer", "", "peer name or Device ID")
	local := fs.String("local", "", "local source file")
	remote := fs.String("remote", "", "remote virtual path")
	overwrite := fs.Bool("overwrite", false, "overwrite existing remote file")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(*hubAddr, m.HubPin), id, m, *peer)
	if err != nil {
		return err
	}
	defer done()
	chunks, err := core.RemoteUpload(ctx, conn, *local, *remote, core.Phase0ChunkSize, *overwrite, 0)
	if err != nil {
		return err
	}
	fmt.Printf("uploaded %s -> %s (%d chunks)\n", *local, *remote, chunks)
	return nil
}

func cmdAction(args []string) error {
	fs := flag.NewFlagSet("action", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	peer := fs.String("peer", "", "peer name or Device ID")
	actionID := fs.String("id", "", "action ID")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(*hubAddr, m.HubPin), id, m, *peer)
	if err != nil {
		return err
	}
	defer done()
	res, err := core.RemoteRunAction(ctx, conn, *actionID, nil)
	if err != nil {
		return err
	}
	fmt.Printf("exit=%d truncated=%v\n%s\n", res.ExitCode, res.Truncated, res.Output)
	return nil
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	peer := fs.String("peer", "", "peer name or Device ID")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(*hubAddr, m.HubPin), id, m, *peer)
	if err != nil {
		return err
	}
	defer done()
	entries, _, err := core.RemoteAuditRead(ctx, conn, 0, 100)
	if err != nil {
		return err
	}
	for _, e := range entries {
		fmt.Printf("%s ctrl=%s cap=%s target=%s result=%s\n", e.Time, e.ControllerID[:12], e.Capability, e.Target, e.Result)
	}
	return nil
}

func cmdDestroy(args []string) error {
	fs := flag.NewFlagSet("destroy", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	lockPass := fs.String("lock-pass", "", "group lock passphrase")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, _, _, m, err := loadState(*dataDir)
	if err != nil {
		return err
	}
	salt, _ := hex.DecodeString(m.Lock.SaltHex)
	lockPriv, _, err := core.DeriveLockKey(*lockPass, salt, m.Lock.Passes, m.Lock.MemoryKiB, m.Lock.Lanes)
	if err != nil {
		return err
	}
	dm, err := core.BuildDestroyMessage(m.GroupID, lockPriv)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, m.HubPin)
	if err := hc.PostTombstone(dm); err != nil {
		return err
	}
	ts := core.NewTombstoneStore(filepath.Join(*dataDir, "tombstones.json"))
	if err := ts.AcceptDestroy(m, dm, filepath.Join(*dataDir, "manifest.json")); err != nil {
		return err
	}
	fmt.Printf("group %s destroyed and tombstone recorded.\n", m.GroupID)
	return nil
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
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

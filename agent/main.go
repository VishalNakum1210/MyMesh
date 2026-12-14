package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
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
		fmt.Fprintln(os.Stderr, "usage: meshagent <join|enroll|run|install-service|uninstall-service> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "join":
		err = cmdJoin(os.Args[2:])
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "install-service":
		err = cmdInstallService(os.Args[2:])
	case "uninstall-service":
		err = cmdUninstallService()
	default:
		fmt.Fprintln(os.Stderr, "usage: meshagent <join|enroll|run|install-service|uninstall-service> [flags]")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadOrCreateIdentity(dataDir string) (*core.Identity, error) {
	keyPath := filepath.Join(dataDir, "identity.key")
	id, err := core.LoadIdentityKey(keyPath)
	if err == nil {
		return id, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	id, err = core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		return nil, err
	}
	if err := core.SaveIdentityKey(keyPath, id); err != nil {
		return nil, err
	}
	return id, nil
}

func cmdJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	hubPin := fs.String("hub-pin", "", "hub SHA-256 pin (64 hex chars)")
	groupID := fs.String("group", "", "group_id (32 hex chars)")
	token := fs.String("token", "", "16-byte invite token hex")
	name := fs.String("name", "", "device display name")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	allowRoot := fs.Bool("allow-root", false, "allow running as root/administrator (S9)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := core.CheckUnprivileged(*allowRoot); err != nil {
		return err
	}
	if *hubAddr == "" || *hubPin == "" || *groupID == "" || *token == "" {
		return errors.New("--hub, --hub-pin, --group, and --token are required")
	}
	if *name == "" {
		*name, _ = os.Hostname()
	}

	ts := core.NewTombstoneStore(filepath.Join(*dataDir, "tombstones.json"))
	if dead, err := ts.IsDestroyed(*groupID); err == nil && dead {
		return errors.New("group is destroyed (tombstone recorded); refusing to join")
	}

	id, err := loadOrCreateIdentity(*dataDir)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, *hubPin)
	reqID, code, err := hc.SubmitJoinRequest(*groupID, *token, id, *name, runtime.GOOS)
	if err != nil {
		return err
	}
	fmt.Printf("join request submitted (id=%s)\nCompare this 6-digit code with your admin: %s\nWaiting for approval...\n", reqID, code)

	store := core.NewManifestStore(filepath.Join(*dataDir, "manifest.json"))
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		chain, err := hc.GetManifests(*groupID, 1, id.DeviceID, id.Alg, id.Signer)
		if err == nil && len(chain) > 0 {
			if _, m, err := store.AcceptChain(chain); err == nil {
				fmt.Printf("joined group %s (manifest v%d, device_id=%s)\n", m.GroupID, m.Version, id.DeviceID)
				return nil
			}
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("timed out waiting for admin approval")
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	hubPin := fs.String("hub-pin", "", "hub SHA-256 pin (64 hex chars)")
	name := fs.String("name", "", "device display name")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	allowRoot := fs.Bool("allow-root", false, "allow running as root/administrator (S9)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := core.CheckUnprivileged(*allowRoot); err != nil {
		return err
	}
	if *hubAddr == "" || *hubPin == "" {
		return errors.New("--hub and --hub-pin are required")
	}
	if *name == "" {
		*name, _ = os.Hostname()
	}

	id, err := loadOrCreateIdentity(*dataDir)
	if err != nil {
		return err
	}
	words, err := core.FingerprintWords(id.Alg, id.PubBytes)
	if err != nil {
		return err
	}
	hc := core.NewHubClient(*hubAddr, *hubPin)
	offerID, err := hc.PostEnrolOffer(id, *name, runtime.GOOS)
	if err != nil {
		return err
	}
	fmt.Printf("offer_id=%s\nfingerprint=%s\nWaiting for admin approval...\n", offerID, strings.Join(words, " "))

	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		status, groupID, err := hc.PollEnrolOffer(offerID, id)
		if err == nil && status == "approved" && groupID != "" {
			chain, err := hc.GetManifests(groupID, 1, id.DeviceID, id.Alg, id.Signer)
			if err != nil || len(chain) == 0 {
				time.Sleep(2 * time.Second)
				continue
			}
			store := core.NewManifestStore(filepath.Join(*dataDir, "manifest.json"))
			sm, m, err := store.AcceptChain(chain)
			if err != nil {
				return err
			}
			// Find signing admin fingerprint and ask user confirmation (Sec. 6.3).
			for _, sig := range sm.Signatures {
				for _, d := range m.Devices {
					if d.ID == sig.SignerID && d.AdminPub != "" {
						pub, _ := hex.DecodeString(d.AdminPub)
						aw, _ := core.FingerprintWords(d.AdminAlg, pub)
						fmt.Printf("Approving admin (%s) fingerprint: %s\nType 'yes' to trust and complete enrolment: ", d.Name, strings.Join(aw, " "))
						sc := bufio.NewScanner(os.Stdin)
						if sc.Scan() && strings.TrimSpace(strings.ToLower(sc.Text())) == "yes" {
							fmt.Printf("enrolled in group %s (manifest v%d)\n", m.GroupID, m.Version)
							return nil
						}
						_ = os.Remove(filepath.Join(*dataDir, "manifest.json"))
						return errors.New("enrolment aborted by user")
					}
				}
			}
			return errors.New("no valid admin signature found")
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("enrolment offer timed out")
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	listenAddr := fs.String("listen", ":9443", "QUIC UDP listen address")
	advAddr := fs.String("addr", "", "advertised address hint (e.g. 100.x.y.z:9443)")
	rootsSpec := fs.String("roots", "", "comma-separated alias=path pairs (e.g. docs=/home/u/docs)")
	actionsPath := fs.String("actions", "", "optional actions.json path")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	allowShell := fs.Bool("allow-shell", false, "local opt-in to permit interactive shell (Sec. 6.7)")
	allowRoot := fs.Bool("allow-root", false, "allow running as root/administrator (S9)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := core.CheckUnprivileged(*allowRoot); err != nil {
		return err
	}

	id, err := core.LoadIdentityKey(filepath.Join(*dataDir, "identity.key"))
	if err != nil {
		return fmt.Errorf("load identity.key (join or create-group first): %w", err)
	}
	manifestPath := filepath.Join(*dataDir, "manifest.json")
	store := core.NewManifestStore(manifestPath)
	_, m, err := store.Load()
	if err != nil {
		return fmt.Errorf("load manifest.json: %w", err)
	}

	ts := core.NewTombstoneStore(filepath.Join(*dataDir, "tombstones.json"))
	if dead, err := ts.IsDestroyed(m.GroupID); err == nil && dead {
		return errors.New("group is destroyed (tombstone recorded)")
	}

	roots := make(map[string]string)
	if *rootsSpec != "" {
		for _, pair := range strings.Split(*rootsSpec, ",") {
			kv := strings.SplitN(strings.TrimSpace(pair), "=", 2)
			if len(kv) != 2 {
				return fmt.Errorf("invalid --roots entry %q", pair)
			}
			roots[kv[0]] = kv[1]
		}
	} else if home, err := os.UserHomeDir(); err == nil {
		docsDir := filepath.Join(home, "Documents")
		if fi, err := os.Stat(docsDir); err == nil && fi.IsDir() {
			roots["docs"] = docsDir
		}
	}
	st, err := core.NewLocalStorage(roots)
	if err != nil {
		return err
	}
	al, err := core.NewAuditLogger(filepath.Join(*dataDir, "audit.log"), 0)
	if err != nil {
		return err
	}

	var actionDefs []core.ActionDef
	actFile := *actionsPath
	if actFile == "" {
		candidate := filepath.Join(*dataDir, "actions.json")
		if _, err := os.Stat(candidate); err == nil {
			actFile = candidate
		}
	}
	if actFile != "" {
		b, err := os.ReadFile(actFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &actionDefs); err != nil {
			return err
		}
	} else {
		actionDefs = core.DefaultActionDefs()
	}
	ar, err := core.NewActionRunner(id.DeviceID, m, actionDefs, al)
	if err != nil {
		return err
	}

	peerSet := core.PeerSetFromManifest(m)
	tlsConf, err := core.MutualTLSConfig(id, peerSet)
	if err != nil {
		return err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return err
	}
	defer tr.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ln, err := tr.Listen(ctx, *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	hint := *advAddr
	if hint == "" {
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		if port == "" {
			port = "9443"
		}
		hint = net.JoinHostPort(core.DetectAdvertiseIP(), port)
	}
	fileSrv := core.NewFileServer(id.DeviceID, m, st, al)
	shellGate := core.NewShellGate(id.DeviceID, m, *allowShell, al)

	var manifestMu sync.RWMutex
	curManifest := func() *core.Manifest {
		manifestMu.RLock()
		defer manifestMu.RUnlock()
		return m
	}

	hubAddrVal := *hubAddr
	if hubAddrVal == "" {
		if b, err := os.ReadFile(filepath.Join(*dataDir, "ui.json")); err == nil {
			var uc struct {
				HubAddr string `json:"hub_addr"`
			}
			if json.Unmarshal(b, &uc) == nil && uc.HubAddr != "" {
				hubAddrVal = uc.HubAddr
			}
		}
	}

	var hc *core.HubClient
	if hubAddrVal != "" {
		hc = core.NewHubClient(hubAddrVal, m.HubPin)
		_ = hc.ReportSeen(m.GroupID, hint, id)
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = hc.ReportSeen(m.GroupID, hint, id)
					if exists, rawDM, err := hc.GetTombstone(m.GroupID); err == nil && exists {
						var dm core.DestroyMessage
						if json.Unmarshal([]byte(rawDM), &dm) == nil {
							if ts.AcceptDestroy(m, dm, manifestPath) == nil {
								fmt.Fprintln(os.Stderr, "GROUP DESTROYED by lock key; wiping and exiting.")
								cancel()
								return
							}
						}
					}
					if chain, err := hc.GetManifests(curManifest().GroupID, curManifest().Version+1, id.DeviceID, id.Alg, id.Signer); err == nil && len(chain) > 0 {
						if _, newM, err := store.AcceptChain(chain); err == nil {
							manifestMu.Lock()
							m = newM
							manifestMu.Unlock()
							peerSet.Replace(peerIDs(newM)...)
							fileSrv.UpdateManifest(newM)
							ar.UpdateManifest(newM)
							shellGate.UpdateManifest(newM)
						}
					}
				}
			}
		}()
	}

	fmt.Printf("meshagent running: device_id=%s group=%s listen=%s\n", id.DeviceID, m.GroupID, ln.Addr())

	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go func(c core.Conn) {
			defer c.Close()
			for {
				s, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				stype, err := core.ReadStreamHeader(s)
				if err != nil {
					s.Reset(1)
					continue
				}
				switch stype {
				case core.StreamFiles:
					go fileSrv.HandleStream(c, s)
				case core.StreamActions:
					go core.HandleActionStream(ctx, c, s, ar)
				case core.StreamShell:
					go core.HandleShellStream(ctx, c, s, shellGate)
				case core.StreamControl:
					cm := curManifest()
					go core.HandleControlStream(c, s, cm, id.DeviceID, al, func(dm core.DestroyMessage) error {
						if err := ts.AcceptDestroy(cm, dm, manifestPath); err != nil {
							return err
						}
						cancel()
						return nil
					})
				default:
					s.Reset(1)
				}
			}
		}(conn)
	}
}

func peerIDs(m *core.Manifest) []string {
	out := make([]string, 0, len(m.Devices))
	for _, d := range m.Devices {
		out = append(out, d.ID)
	}
	return out
}

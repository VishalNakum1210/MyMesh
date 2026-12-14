package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultRoots returns safe default root aliases for the current user's folders.
func DefaultRoots() map[string]string {
	roots := make(map[string]string)
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return roots
	}
	candidates := map[string]string{
		"home":      home,
		"docs":      filepath.Join(home, "Documents"),
		"downloads": filepath.Join(home, "Downloads"),
		"desktop":   filepath.Join(home, "Desktop"),
	}
	for alias, p := range candidates {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			roots[alias] = p
		}
	}
	return roots
}

// StartEmbeddedAgent starts the QUIC target agent in-process using dataDir and returns a stop func.
// Safe to call in a goroutine from the single MyMesh binary.
func StartEmbeddedAgent(ctx context.Context, dataDir, hubAddr, listenAddr string, allowShell bool) (func(), error) {
	id, err := LoadIdentityKey(filepath.Join(dataDir, "identity.key"))
	if err != nil {
		return nil, err
	}
	manifestPath := filepath.Join(dataDir, "manifest.json")
	store := NewManifestStore(manifestPath)
	_, m, err := store.Load()
	if err != nil {
		return nil, err
	}
	ts := NewTombstoneStore(filepath.Join(dataDir, "tombstones.json"))
	if dead, err := ts.IsDestroyed(m.GroupID); err == nil && dead {
		return nil, errors.New("group destroyed")
	}

	if hubAddr == "" {
		if b, err := os.ReadFile(filepath.Join(dataDir, "ui.json")); err == nil {
			var uc struct {
				HubAddr string `json:"hub_addr"`
			}
			if json.Unmarshal(b, &uc) == nil && uc.HubAddr != "" {
				hubAddr = uc.HubAddr
			}
		}
	}

	st, err := NewLocalStorage(DefaultRoots())
	if err != nil {
		return nil, err
	}
	al, err := NewAuditLogger(filepath.Join(dataDir, "audit.log"), 0)
	if err != nil {
		return nil, err
	}

	var actionDefs []ActionDef
	if b, err := os.ReadFile(filepath.Join(dataDir, "actions.json")); err == nil {
		if err := json.Unmarshal(b, &actionDefs); err != nil {
			return nil, err
		}
	} else if os.IsNotExist(err) {
		actionDefs = DefaultActionDefs()
	}
	ar, err := NewActionRunner(id.DeviceID, m, actionDefs, al)
	if err != nil {
		return nil, err
	}

	peerSet := PeerSetFromManifest(m)
	tlsConf, err := MutualTLSConfig(id, peerSet)
	if err != nil {
		return nil, err
	}
	tr, err := NewQUICTransport(tlsConf)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	ln, err := tr.Listen(runCtx, listenAddr)
	if err != nil {
		cancel()
		_ = tr.Close()
		return nil, err
	}

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if port == "" {
		port = "9443"
	}
	hint := net.JoinHostPort(DetectAdvertiseIP(), port)
	fileSrv := NewFileServer(id.DeviceID, m, st, al)
	shellGate := NewShellGate(id.DeviceID, m, allowShell, al)

	var manifestMu sync.RWMutex
	curM := func() *Manifest {
		manifestMu.RLock()
		defer manifestMu.RUnlock()
		return m
	}

	if hubAddr != "" {
		hc := NewHubClient(hubAddr, m.HubPin)
		_ = hc.ReportSeen(m.GroupID, hint, id)
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					cm := curM()
					_ = hc.ReportSeen(cm.GroupID, hint, id)
					if exists, rawDM, err := hc.GetTombstone(cm.GroupID); err == nil && exists {
						var dm DestroyMessage
						if json.Unmarshal([]byte(rawDM), &dm) == nil {
							if ts.AcceptDestroy(cm, dm, manifestPath) == nil {
								cancel()
								return
							}
						}
					}
					if chain, err := hc.GetManifests(cm.GroupID, cm.Version+1, id.DeviceID, id.Alg, id.Signer); err == nil && len(chain) > 0 {
						if _, newM, err := store.AcceptChain(chain); err == nil {
							manifestMu.Lock()
							m = newM
							manifestMu.Unlock()
							peerSet.Replace(peerIDsFromManifest(newM)...)
							fileSrv.UpdateManifest(newM)
							ar.UpdateManifest(newM)
							shellGate.UpdateManifest(newM)
						}
					}
				}
			}
		}()
	}

	go func() {
		for {
			conn, err := ln.Accept(runCtx)
			if err != nil {
				return
			}
			go func(c Conn) {
				defer c.Close()
				for {
					s, err := c.AcceptStream(runCtx)
					if err != nil {
						return
					}
					stype, err := ReadStreamHeader(s)
					if err != nil {
						s.Reset(1)
						continue
					}
					switch stype {
					case StreamFiles:
						go fileSrv.HandleStream(c, s)
					case StreamActions:
						go HandleActionStream(runCtx, c, s, ar)
					case StreamShell:
						go HandleShellStream(runCtx, c, s, shellGate)
					case StreamControl:
						cm := curM()
						go HandleControlStream(c, s, cm, id.DeviceID, al, func(dm DestroyMessage) error {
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
	}()

	stop := func() {
		cancel()
		_ = ln.Close()
		_ = tr.Close()
	}
	return stop, nil
}

func peerIDsFromManifest(m *Manifest) []string {
	out := make([]string, 0, len(m.Devices))
	for _, d := range m.Devices {
		out = append(out, d.ID)
	}
	return out
}

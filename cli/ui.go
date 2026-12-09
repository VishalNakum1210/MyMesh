package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mymesh/core"
)

//go:embed ui/index.html
var uiHTML string

type uiConfig struct {
	HubAddr string `json:"hub_addr"`
}

func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	listenAddr := fs.String("listen", "127.0.0.1:0", "local UI listen address")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	noOpen := fs.Bool("no-open", false, "do not auto-open browser window")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}

	var csrfRaw [16]byte
	_, _ = rand.Read(csrfRaw[:])
	csrf := hex.EncodeToString(csrfRaw[:])
	renderedHTML := strings.ReplaceAll(uiHTML, "__CSRF_TOKEN__", csrf)

	srv := &uiServer{
		dataDir: *dataDir,
		hubAddr: *hubAddr,
		csrf:    csrf,
		html:    renderedHTML,
	}
	srv.loadHubConfig()
	if _, err := os.Stat(filepath.Join(*dataDir, "manifest.json")); err == nil {
		core.StartAgentBackground(*dataDir, srv.hubAddr)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	url := "http://" + ln.Addr().String()
	fmt.Printf("MyMesh GUI running at %s\n", url)
	if !*noOpen {
		openAppWindow(url)
	}

	httpSrv := &http.Server{
		Handler:           srv.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return httpSrv.Serve(ln)
}

func openAppWindow(url string) {
	if runtime.GOOS == "windows" {
		for _, browser := range []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		} {
			if _, err := os.Stat(browser); err == nil {
				_ = exec.Command(browser, "--app="+url).Start()
				return
			}
		}
		_ = exec.Command("cmd", "/c", "start", url).Start()
		return
	}
	_ = exec.Command("xdg-open", url).Start()
}

type uiServer struct {
	dataDir string
	hubAddr string
	csrf    string
	html    string
}

func (u *uiServer) cfgPath() string { return filepath.Join(u.dataDir, "ui.json") }

func (u *uiServer) loadHubConfig() {
	if u.hubAddr != "" {
		u.saveHubConfig(u.hubAddr)
		return
	}
	if b, err := os.ReadFile(u.cfgPath()); err == nil {
		var c uiConfig
		if json.Unmarshal(b, &c) == nil && c.HubAddr != "" {
			u.hubAddr = c.HubAddr
		}
	}
}

func (u *uiServer) saveHubConfig(addr string) {
	u.hubAddr = addr
	b, _ := json.Marshal(uiConfig{HubAddr: addr})
	_ = os.WriteFile(u.cfgPath(), b, 0o600)
}

func (u *uiServer) checkCSRF(r *http.Request) bool {
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok = r.URL.Query().Get("csrf")
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(u.csrf)) == 1
}

func (u *uiServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, u.html)
	})

	guard := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !u.checkCSRF(r) {
				uiJSONErr(w, http.StatusForbidden, "invalid csrf token")
				return
			}
			fn(w, r)
		}
	}

	mux.HandleFunc("/api/state", guard(u.handleState))
	mux.HandleFunc("/api/create-group", guard(u.handleCreateGroup))
	mux.HandleFunc("/api/join", guard(u.handleJoin))
	mux.HandleFunc("/api/invite", guard(u.handleInvite))
	mux.HandleFunc("/api/requests", guard(u.handleRequests))
	mux.HandleFunc("/api/approve", guard(u.handleApprove))
	mux.HandleFunc("/api/grant", guard(u.handleGrant))
	mux.HandleFunc("/api/files/list", guard(u.handleFilesList))
	mux.HandleFunc("/api/files/download", guard(u.handleFilesDownload))
	mux.HandleFunc("/api/files/upload", guard(u.handleFilesUpload))
	mux.HandleFunc("/api/action", guard(u.handleAction))
	mux.HandleFunc("/api/audit", guard(u.handleAudit))
	mux.HandleFunc("/api/destroy", guard(u.handleDestroy))
	return mux
}

func uiJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func uiJSONErr(w http.ResponseWriter, code int, msg string) {
	uiJSON(w, code, map[string]string{"error": msg})
}

func (u *uiServer) handleState(w http.ResponseWriter, _ *http.Request) {
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		defHub := u.hubAddr
		if defHub == "" {
			defHub = core.DetectAdvertiseIP() + ":8443"
		}
		defPin := ""
		if hubID, herr := core.LoadIdentityKey(filepath.Join(u.dataDir, "hubdata", "hub.key")); herr == nil {
			defPin = hubID.DeviceID
		}
		uiJSON(w, http.StatusOK, map[string]any{
			"enrolled":        false,
			"hub_addr":        u.hubAddr,
			"default_hub":     defHub,
			"default_hub_pin": defPin,
		})
		return
	}
	seenMap := make(map[string]core.DeviceSeenInfo)
	if u.hubAddr != "" {
		if seen, err := core.NewHubClient(u.hubAddr, m.HubPin).GetDevicesSeen(m.GroupID, id); err == nil {
			for _, s := range seen {
				seenMap[s.DeviceID] = s
			}
		}
	}
	adminCount := 0
	devs := make([]map[string]any, 0, len(m.Devices))
	for _, d := range m.Devices {
		if d.Role == "admin" {
			adminCount++
		}
		online := false
		if s, ok := seenMap[d.ID]; ok && time.Since(time.Unix(s.LastSeen, 0)) < 2*time.Minute {
			online = true
		}
		devs = append(devs, map[string]any{
			"id": d.ID, "name": d.Name, "role": d.Role, "platform": d.Platform, "online": online,
		})
	}
	uiJSON(w, http.StatusOK, map[string]any{
		"enrolled":    true,
		"hub_addr":    u.hubAddr,
		"group_id":    m.GroupID,
		"version":     m.Version,
		"admin_count": adminCount,
		"devices":     devs,
	})
}

func (u *uiServer) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hub      string `json:"hub"`
		HubPin   string `json:"hub_pin"`
		Name     string `json:"name"`
		Pass     string `json:"pass"`
		LockPass string `json:"lock_pass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		uiJSONErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if req.Name == "" {
		req.Name, _ = os.Hostname()
	}
	id, err := core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := core.SaveIdentityKey(filepath.Join(u.dataDir, "identity.key"), id); err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := core.SaveEncryptedAdminKey(filepath.Join(u.dataDir, "admin.key"), admPriv, req.Pass); err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	words, _, recPub, err := core.GenerateEmergencyKey()
	if err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, err := core.DeriveLockKey(req.LockPass, salt, core.DefaultArgon2Passes, core.DefaultArgon2MemoryKiB, core.DefaultArgon2Lanes)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	gidBytes := make([]byte, 16)
	_, _ = rand.Read(gidBytes)
	groupID := hex.EncodeToString(gidBytes)
	m := core.Manifest{
		V: 1, GroupID: groupID, Version: 1, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		State: core.ManifestStateActive, Kind: core.ManifestKindNormal, HubPin: req.HubPin,
		Devices: []core.ManifestDevice{{
			ID: id.DeviceID, Name: req.Name, IdentityPub: hex.EncodeToString(id.PubBytes),
			IdentityAlg: id.Alg, AdminPub: hex.EncodeToString(admPub), AdminAlg: core.AlgEd25519,
			Role: "admin", Platform: runtime.GOOS,
		}},
		Permissions: []core.PermissionRule{}, RecoveryPub: hex.EncodeToString(recPub),
		Lock: core.LockConfig{
			Pub: hex.EncodeToString(lockPub), SaltHex: hex.EncodeToString(salt),
			MemoryKiB: core.DefaultArgon2MemoryKiB, Passes: core.DefaultArgon2Passes, Lanes: core.DefaultArgon2Lanes,
		},
	}
	payload, _ := json.Marshal(m)
	sig, _ := core.SignManifestPayload(payload, id.DeviceID, core.AlgEd25519, admPriv)
	sm := &core.SignedManifest{Payload: payload, Signatures: []core.ManifestSignature{sig}}

	if err := core.NewHubClient(req.Hub, req.HubPin).CreateGroup(sm); err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, _, err := core.NewManifestStore(filepath.Join(u.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{sm}); err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.saveHubConfig(req.Hub)
	core.StartAgentBackground(u.dataDir, u.hubAddr)
	uiJSON(w, http.StatusOK, map[string]string{"group_id": groupID, "words": words})
}

func (u *uiServer) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hub     string `json:"hub"`
		HubPin  string `json:"hub_pin"`
		GroupID string `json:"group_id"`
		Token   string `json:"token"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		uiJSONErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if req.Name == "" {
		req.Name, _ = os.Hostname()
	}
	id, err := core.LoadIdentityKey(filepath.Join(u.dataDir, "identity.key"))
	if os.IsNotExist(err) {
		id, err = core.GenerateIdentity(core.AlgEd25519)
		if err == nil {
			err = core.SaveIdentityKey(filepath.Join(u.dataDir, "identity.key"), id)
		}
	}
	if err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hc := core.NewHubClient(req.Hub, req.HubPin)
	reqID, code, err := hc.SubmitJoinRequest(req.GroupID, req.Token, id, req.Name, runtime.GOOS)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	u.saveHubConfig(req.Hub)
	go func() {
		store := core.NewManifestStore(filepath.Join(u.dataDir, "manifest.json"))
		for range 120 {
			if chain, err := hc.GetManifests(req.GroupID, 1, id.DeviceID, id.Alg, id.Signer); err == nil && len(chain) > 0 {
				if _, _, err := store.AcceptChain(chain); err == nil {
					core.StartAgentBackground(u.dataDir, u.hubAddr)
					return
				}
			}
			time.Sleep(2 * time.Second)
		}
	}()
	uiJSON(w, http.StatusOK, map[string]string{"request_id": reqID, "code": code})
}

func (u *uiServer) handleInvite(w http.ResponseWriter, r *http.Request) {
	var req struct{ Pass string `json:"pass"` }
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(u.dataDir, "admin.key"), req.Pass)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	tok, err := core.NewHubClient(u.hubAddr, m.HubPin).CreateInvite(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]string{"hub": u.hubAddr, "hub_pin": m.HubPin, "group_id": m.GroupID, "token": tok})
}

func (u *uiServer) handleRequests(w http.ResponseWriter, r *http.Request) {
	var req struct{ Pass string `json:"pass"` }
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(u.dataDir, "admin.key"), req.Pass)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	reqs, err := core.NewHubClient(u.hubAddr, m.HubPin).ListJoinRequests(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"requests": reqs})
}

func (u *uiServer) handleApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ReqID string `json:"req_id"`
		Pass  string `json:"pass"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, store, sm, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(u.dataDir, "admin.key"), req.Pass)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	hc := core.NewHubClient(u.hubAddr, m.HubPin)
	reqs, err := hc.ListJoinRequests(m.GroupID, id.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var target *core.JoinRequestInfo
	for i := range reqs {
		if reqs[i].ID == req.ReqID && reqs[i].Status == "pending" {
			target = &reqs[i]
			break
		}
	}
	if target == nil {
		uiJSONErr(w, http.StatusNotFound, "pending request not found")
		return
	}
	if err := hc.ApproveJoinRequest(m.GroupID, req.ReqID, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	pubBytes, _ := hex.DecodeString(target.NewIdentityPub)
	newDev := core.ManifestDevice{
		ID: core.ComputeDeviceID(target.Alg, pubBytes), Name: target.Name,
		IdentityPub: target.NewIdentityPub, IdentityAlg: target.Alg, Role: "member", Platform: target.Platform,
	}
	prevSum := sha256.Sum256(sm.Payload)
	nextM := *m
	nextM.Version = m.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	nextM.Devices = append(append([]core.ManifestDevice{}, m.Devices...), newDev)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, id.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := hc.PutManifest(m.GroupID, smNext, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	_, _, _ = store.AcceptChain([]*core.SignedManifest{smNext})
	uiJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (u *uiServer) handleGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
		Target string `json:"target"`
		Caps   string `json:"caps"`
		Roots  string `json:"roots"`
		Pass   string `json:"pass"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, store, sm, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(u.dataDir, "admin.key"), req.Pass)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	prevSum := sha256.Sum256(sm.Payload)
	nextM := *m
	nextM.Version = m.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	rule := core.PermissionRule{
		Target: req.Target, Source: req.Source,
		Capabilities: strings.Split(req.Caps, ","), RootAliases: strings.Split(req.Roots, ","),
	}
	nextM.Permissions = append(append([]core.PermissionRule{}, m.Permissions...), rule)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, id.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := core.NewHubClient(u.hubAddr, m.HubPin).PutManifest(m.GroupID, smNext, id.DeviceID, core.AlgEd25519, admPriv); err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	_, _, _ = store.AcceptChain([]*core.SignedManifest{smNext})
	uiJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (u *uiServer) handleFilesList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer string `json:"peer"`
		Path string `json:"path"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(u.hubAddr, m.HubPin), id, m, req.Peer)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer done()
	entries, _, err := core.RemoteList(ctx, conn, req.Path, 0, 5000)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (u *uiServer) handleFilesDownload(w http.ResponseWriter, r *http.Request) {
	peer := r.URL.Query().Get("peer")
	vpath := r.URL.Query().Get("path")
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tmp, err := os.CreateTemp("", "mymesh-dl-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(u.hubAddr, m.HubPin), id, m, peer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer done()
	if _, _, err := core.RemoteDownload(ctx, conn, vpath, tmpPath); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(vpath)))
	http.ServeFile(w, r, tmpPath)
}

func (u *uiServer) handleFilesUpload(w http.ResponseWriter, r *http.Request) {
	peer := r.URL.Query().Get("peer")
	remote := r.URL.Query().Get("remote")
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tmp, err := os.CreateTemp("", "mymesh-up-*")
	if err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpPath := tmp.Name()
	_, copyErr := io.Copy(tmp, r.Body)
	_ = tmp.Close()
	defer os.Remove(tmpPath)
	if copyErr != nil {
		uiJSONErr(w, http.StatusBadRequest, copyErr.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(u.hubAddr, m.HubPin), id, m, peer)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer done()
	if _, err := core.RemoteUpload(ctx, conn, tmpPath, remote, core.Phase0ChunkSize, false, 0); err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]string{"status": "uploaded"})
}

func (u *uiServer) handleAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer string `json:"peer"`
		ID   string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(u.hubAddr, m.HubPin), id, m, req.Peer)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer done()
	res, err := core.RemoteRunAction(ctx, conn, req.ID, nil)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, res)
}

func (u *uiServer) handleAudit(w http.ResponseWriter, r *http.Request) {
	var req struct{ Peer string `json:"peer"` }
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	conn, done, err := dialPeer(ctx, core.NewHubClient(u.hubAddr, m.HubPin), id, m, req.Peer)
	if err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer done()
	entries, _, err := core.RemoteAuditRead(ctx, conn, 0, 100)
	if err != nil {
		uiJSONErr(w, http.StatusForbidden, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (u *uiServer) handleDestroy(w http.ResponseWriter, r *http.Request) {
	var req struct{ LockPass string `json:"lock_pass"` }
	_ = json.NewDecoder(r.Body).Decode(&req)
	_, _, _, m, err := loadState(u.dataDir)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	salt, _ := hex.DecodeString(m.Lock.SaltHex)
	lockPriv, _, err := core.DeriveLockKey(req.LockPass, salt, m.Lock.Passes, m.Lock.MemoryKiB, m.Lock.Lanes)
	if err != nil {
		uiJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	dm, err := core.BuildDestroyMessage(m.GroupID, lockPriv)
	if err != nil {
		uiJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := core.NewHubClient(u.hubAddr, m.HubPin).PostTombstone(dm); err != nil {
		uiJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = core.NewTombstoneStore(filepath.Join(u.dataDir, "tombstones.json")).AcceptDestroy(m, dm, filepath.Join(u.dataDir, "manifest.json"))
	uiJSON(w, http.StatusOK, map[string]string{"status": "destroyed"})
}

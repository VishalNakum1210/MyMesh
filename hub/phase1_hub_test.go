package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"mymesh/core"
	"mymesh/hubsvc"
)

func newPinnedHubClient(hubPin string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: core.HubTLSConfig(hubPin),
		},
	}
}

func fetchNonce(t *testing.T, cli *http.Client, baseURL string) (string, []byte) {
	t.Helper()
	resp, err := cli.Post(baseURL+"/v1/challenge", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/challenge: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge status %d", resp.StatusCode)
	}
	var out struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(out.Nonce)
	if err != nil || len(raw) != 16 {
		t.Fatalf("bad nonce %q", out.Nonce)
	}
	return out.Nonce, raw
}

func doSignedReq(t *testing.T, cli *http.Client, baseURL, method, path string, body []byte, devID, alg string, signer crypto.Signer) *http.Response {
	t.Helper()
	nonceHex, nonceRaw := fetchNonce(t, cli, baseURL)
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	msg := core.BuildHubRequestSignInput(nonceRaw, method, path, body)
	sig, err := core.SignApp(alg, signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	if devID != "" {
		req.Header.Set("X-Mesh-Device", devID)
	}
	req.Header.Set("X-Mesh-Nonce", nonceHex)
	req.Header.Set("X-Mesh-Sig", hex.EncodeToString(sig))
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHubPinnedTLSJoinEnrolAndMaliciousHubS21(t *testing.T) {
	srv, err := hubsvc.NewServer(filepath.Join(t.TempDir(), "hub.db"), nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	baseURL := "https://" + addr

	// Wrong hub_pin must fail TLS handshake (S3, S17).
	badCli := newPinnedHubClient("0000000000000000000000000000000000000000000000000000000000000000")
	if _, err := badCli.Post(baseURL+"/v1/challenge", "application/json", nil); err == nil {
		t.Fatal("expected wrong hub_pin to fail TLS handshake")
	}

	cli := newPinnedHubClient(srv.HubPin())

	// Create admin & group v1.
	adminID, _ := core.GenerateIdentity(core.AlgEd25519)
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, _, recPub, _ := core.GenerateEmergencyKey()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, _ := core.DeriveLockKey("strong-hub-test-passphrase", salt, core.DefaultArgon2Passes, core.MinArgon2MemoryKiB, 1)
	gidBytes := make([]byte, 16)
	_, _ = rand.Read(gidBytes)
	groupID := hex.EncodeToString(gidBytes)

	devAdmin := core.ManifestDevice{
		ID: adminID.DeviceID, Name: "admin", IdentityPub: hex.EncodeToString(adminID.PubBytes),
		IdentityAlg: adminID.Alg, AdminPub: hex.EncodeToString(admPub), AdminAlg: core.AlgEd25519,
		Role: "admin", Platform: "windows",
	}
	m1 := core.Manifest{
		V: 1, GroupID: groupID, Version: 1, State: core.ManifestStateActive, Kind: core.ManifestKindNormal,
		HubPin: srv.HubPin(), Devices: []core.ManifestDevice{devAdmin}, Permissions: []core.PermissionRule{},
		RecoveryPub: hex.EncodeToString(recPub),
		Lock:        core.LockConfig{Pub: hex.EncodeToString(lockPub), SaltHex: hex.EncodeToString(salt), MemoryKiB: core.MinArgon2MemoryKiB, Passes: core.DefaultArgon2Passes, Lanes: 1},
	}
	p1, _ := json.Marshal(m1)
	sig1, _ := core.SignManifestPayload(p1, adminID.DeviceID, core.AlgEd25519, admPriv)
	env1, _ := json.Marshal(core.SignedManifest{Payload: p1, Signatures: []core.ManifestSignature{sig1}})

	resp, err := cli.Post(baseURL+"/v1/groups", "application/json", bytes.NewReader(env1))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create group failed: (%v, %v)", resp, err)
	}
	resp.Body.Close()

	// Create invite (admin-signed).
	invResp := doSignedReq(t, cli, baseURL, http.MethodPost, "/v1/groups/"+groupID+"/invites", nil, adminID.DeviceID, core.AlgEd25519, admPriv)
	if invResp.StatusCode != http.StatusCreated {
		t.Fatalf("create invite status %d", invResp.StatusCode)
	}
	var invOut struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(invResp.Body).Decode(&invOut)
	invResp.Body.Close()

	// New device submits join request.
	joinerID, _ := core.GenerateIdentity(core.AlgP256)
	joinBody, _ := json.Marshal(map[string]string{
		"token":            invOut.Token,
		"new_identity_pub": hex.EncodeToString(joinerID.PubBytes),
		"alg":              joinerID.Alg,
		"name":             "linux-laptop",
		"platform":         "linux",
	})
	jrResp, err := cli.Post(baseURL+"/v1/groups/"+groupID+"/join-requests", "application/json", bytes.NewReader(joinBody))
	if err != nil || jrResp.StatusCode != http.StatusCreated {
		t.Fatalf("join request failed: (%v, %v)", jrResp, err)
	}
	var jrOut struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	_ = json.NewDecoder(jrResp.Body).Decode(&jrOut)
	jrResp.Body.Close()

	// Duplicate join request with same token must be rejected.
	dupResp, err := cli.Post(baseURL+"/v1/groups/"+groupID+"/join-requests", "application/json", bytes.NewReader(joinBody))
	if err != nil || dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate token, got (%v, %v)", dupResp, err)
	}
	dupResp.Body.Close()

	// Verify 6-digit join code matches locally.
	tokRaw, _ := hex.DecodeString(invOut.Token)
	admIDRaw, _ := hex.DecodeString(adminID.DeviceID)
	wantCode, _ := core.ComputeJoinCode(tokRaw, joinerID.Alg, joinerID.PubBytes, admIDRaw)
	if jrOut.Code != wantCode {
		t.Fatalf("join code mismatch: hub=%s local=%s", jrOut.Code, wantCode)
	}

	// Admin approves join request & publishes v2 manifest.
	appResp := doSignedReq(t, cli, baseURL, http.MethodPost, "/v1/groups/"+groupID+"/join-requests/"+jrOut.RequestID+"/approve", nil, adminID.DeviceID, core.AlgEd25519, admPriv)
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve status %d", appResp.StatusCode)
	}
	appResp.Body.Close()

	sum1 := sha256.Sum256(p1)
	devJoiner := core.ManifestDevice{
		ID: joinerID.DeviceID, Name: "linux-laptop", IdentityPub: hex.EncodeToString(joinerID.PubBytes),
		IdentityAlg: joinerID.Alg, Role: "member", Platform: "linux",
	}
	m2 := m1
	m2.Version = 2
	m2.PrevHash = hex.EncodeToString(sum1[:])
	m2.Devices = []core.ManifestDevice{devAdmin, devJoiner}
	p2, _ := json.Marshal(m2)
	sig2, _ := core.SignManifestPayload(p2, adminID.DeviceID, core.AlgEd25519, admPriv)
	env2, _ := json.Marshal(core.SignedManifest{Payload: p2, Signatures: []core.ManifestSignature{sig2}})

	putResp := doSignedReq(t, cli, baseURL, http.MethodPut, "/v1/groups/"+groupID+"/manifests", env2, adminID.DeviceID, core.AlgEd25519, admPriv)
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("put manifest v2 status %d", putResp.StatusCode)
	}
	putResp.Body.Close()

	// Joiner fetches manifest chain as member and validates sequentially.
	getResp := doSignedReq(t, cli, baseURL, http.MethodGet, "/v1/groups/"+groupID+"/manifests?from=1", nil, joinerID.DeviceID, joinerID.Alg, joinerID.Signer)
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("get manifests status %d", getResp.StatusCode)
	}
	var chainOut struct {
		Manifests []*core.SignedManifest `json:"manifests"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&chainOut)
	getResp.Body.Close()

	store := core.NewManifestStore(filepath.Join(t.TempDir(), "joiner_manifest.json"))
	if _, gotM, err := store.AcceptChain(chainOut.Manifests); err != nil || gotM.Version != 2 {
		t.Fatalf("joiner AcceptChain failed: (%v, %v)", gotM, err)
	}

	// Headless enrolment offer: unauthorized poller rejected; offer creator succeeds.
	srvID, _ := core.GenerateIdentity(core.AlgEd25519)
	offerBody, _ := json.Marshal(map[string]string{
		"identity_pub": hex.EncodeToString(srvID.PubBytes),
		"alg":          srvID.Alg,
		"name":         "headless-srv",
		"platform":     "linux",
	})
	offResp, err := cli.Post(baseURL+"/v1/enrol-offers", "application/json", bytes.NewReader(offerBody))
	if err != nil || offResp.StatusCode != http.StatusCreated {
		t.Fatalf("enrol-offers status: %v", err)
	}
	var offOut struct {
		OfferID string `json:"offer_id"`
	}
	_ = json.NewDecoder(offResp.Body).Decode(&offOut)
	offResp.Body.Close()

	// Unauthorized poller (wrong key) rejected.
	badPoll := doSignedReq(t, cli, baseURL, http.MethodGet, "/v1/enrol-offers/"+offOut.OfferID, nil, "", joinerID.Alg, joinerID.Signer)
	if badPoll.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthorized offer poll, got %d", badPoll.StatusCode)
	}
	badPoll.Body.Close()

	// Authorized offer creator poll succeeds.
	okPoll := doSignedReq(t, cli, baseURL, http.MethodGet, "/v1/enrol-offers/"+offOut.OfferID, nil, "", srvID.Alg, srvID.Signer)
	if okPoll.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authorized offer poll, got %d", okPoll.StatusCode)
	}
	okPoll.Body.Close()

	// Malicious hub test (S21): hub DB injects an unsigned/forged v3 manifest; client MUST reject it.
	rogueID, _ := core.GenerateIdentity(core.AlgEd25519)
	sum2 := sha256.Sum256(p2)
	m3Forged := m2
	m3Forged.Version = 3
	m3Forged.PrevHash = hex.EncodeToString(sum2[:])
	m3Forged.Devices = append(m3Forged.Devices, core.ManifestDevice{
		ID: rogueID.DeviceID, Name: "evil", IdentityPub: hex.EncodeToString(rogueID.PubBytes),
		IdentityAlg: rogueID.Alg, Role: "member", Platform: "linux",
	})
	p3Forged, _ := json.Marshal(m3Forged)
	forgedSig, _ := core.SignManifestPayload(p3Forged, adminID.DeviceID, core.AlgEd25519, rogueID.Signer)
	forgedSM := &core.SignedManifest{Payload: p3Forged, Signatures: []core.ManifestSignature{forgedSig}}
	if _, _, err := store.AcceptChain([]*core.SignedManifest{forgedSM}); err == nil {
		t.Fatal("S21 failure: malicious hub forged manifest was accepted")
	}
}

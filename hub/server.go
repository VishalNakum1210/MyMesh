package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"mymesh/core"
)

const (
	maxHubBodyBytes        = 1 << 20
	challengeTTLSeconds    = 60
	inviteTTLSeconds       = 600
	enrolOfferTTLSeconds   = 600
	maxPendingJoinsPerGrp  = 5
	maxAttemptsPerIPPerHr  = 10
	maxActiveOffersPerIP   = 5
)

// Server is the untrusted coordination hub (meshhub) backed by SQLite and pinned TLS 1.3.
type Server struct {
	db      *sql.DB
	id      *core.Identity
	hubPin  string
	pinWord string
	srv     *http.Server
	ln      net.Listener
	mu      sync.Mutex
}

// NewServer initializes the SQLite schema and TLS 1.3 identity for meshhub.
func NewServer(dbPath string, hubID *core.Identity) (*Server, error) {
	if hubID == nil {
		var err error
		hubID, err = core.GenerateIdentity(core.AlgEd25519)
		if err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	words, err := core.FormatHubPinWords(hubID.Alg, hubID.PubBytes)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Server{
		db:      db,
		id:      hubID,
		hubPin:  hubID.DeviceID,
		pinWord: words,
	}
	return s, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS groups (group_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS manifests (
			group_id TEXT NOT NULL,
			version INTEGER NOT NULL,
			kind TEXT NOT NULL,
			status TEXT NOT NULL,
			payload BLOB NOT NULL,
			signatures TEXT NOT NULL,
			received_at INTEGER NOT NULL,
			PRIMARY KEY (group_id, version)
		);`,
		`CREATE TABLE IF NOT EXISTS invites (
			id TEXT PRIMARY KEY,
			group_id TEXT NOT NULL,
			created_by TEXT NOT NULL,
			token_hash TEXT UNIQUE NOT NULL,
			max_uses INTEGER NOT NULL,
			used INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS join_requests (
			id TEXT PRIMARY KEY,
			group_id TEXT NOT NULL,
			token_hash TEXT UNIQUE NOT NULL,
			new_identity_pub TEXT NOT NULL,
			alg TEXT NOT NULL,
			name TEXT NOT NULL,
			platform TEXT NOT NULL,
			code TEXT NOT NULL,
			status TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS enrol_offers (
			offer_id TEXT PRIMARY KEY,
			identity_pub TEXT NOT NULL,
			alg TEXT NOT NULL,
			name TEXT NOT NULL,
			platform TEXT NOT NULL,
			status TEXT NOT NULL,
			group_id TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS devices_seen (
			group_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			last_seen INTEGER NOT NULL,
			addr_hint TEXT NOT NULL,
			push_token TEXT NOT NULL,
			PRIMARY KEY (group_id, device_id)
		);`,
		`CREATE TABLE IF NOT EXISTS tombstones (
			group_id TEXT PRIMARY KEY,
			destroy_message TEXT NOT NULL,
			received_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS challenges (
			nonce_hash TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL,
			used INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS rate_limits (
			key TEXT PRIMARY KEY,
			window_start INTEGER NOT NULL,
			count INTEGER NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// HubPin returns the canonical SHA-256 pin hex for this hub.
func (s *Server) HubPin() string { return s.hubPin }

// HubWords returns the 8-word BIP-39 fingerprint for this hub.
func (s *Server) HubWords() string { return s.pinWord }

// Start binds a TLS 1.3 HTTPS listener on addr and serves hub routes.
func (s *Server) Start(addr string) (string, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/challenge", s.handleChallenge)
	mux.HandleFunc("/v1/groups", s.handleGroups)
	mux.HandleFunc("/v1/groups/", s.handleGroupSubroutes)
	mux.HandleFunc("/v1/enrol-offers", s.handleEnrolOffers)
	mux.HandleFunc("/v1/enrol-offers/", s.handleEnrolOfferSubroutes)

	tlsConf := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.id.Cert},
	}
	ln, err := tls.Listen("tcp", addr, tlsConf)
	if err != nil {
		return "", err
	}
	s.ln = ln
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the hub HTTP server and SQLite database.
func (s *Server) Close() error {
	if s.srv != nil {
		_ = s.srv.Close()
	}
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// HubTLSConfig builds a client *tls.Config that pins hubPin (S3, S17).
func HubTLSConfig(hubPin string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Replaced by VerifyPeerCertificate hub_pin check.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return errors.New("expected one hub certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, alg, err := core.CanonicalPubKeyBytes(cert.PublicKey)
			if err != nil {
				return err
			}
			got := core.ComputeDeviceID(alg, pub)
			if subtle.ConstantTimeCompare([]byte(got), []byte(hubPin)) != 1 {
				return errors.New("hub_pin mismatch")
			}
			return nil
		},
	}
}

func (s *Server) cleanupExpired(now int64) {
	_, _ = s.db.Exec(`DELETE FROM challenges WHERE expires_at < ? OR used = 1`, now)
	_, _ = s.db.Exec(`DELETE FROM invites WHERE expires_at < ?`, now)
	_, _ = s.db.Exec(`DELETE FROM join_requests WHERE expires_at < ?`, now)
	_, _ = s.db.Exec(`DELETE FROM enrol_offers WHERE expires_at < ?`, now)
	// rate_limits is intentionally never deleted with expired request rows (S11).
}

func (s *Server) checkRateLimit(key string, limit int, windowSec int64, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var winStart int64
	var count int
	err := s.db.QueryRow(`SELECT window_start, count FROM rate_limits WHERE key = ?`, key).Scan(&winStart, &count)
	if err == sql.ErrNoRows || now-winStart >= windowSec {
		_, _ = s.db.Exec(`INSERT OR REPLACE INTO rate_limits(key, window_start, count) VALUES(?, ?, 1)`, key, now)
		return true
	}
	if err != nil {
		return false
	}
	if count >= limit {
		return false
	}
	_, _ = s.db.Exec(`UPDATE rate_limits SET count = count + 1 WHERE key = ?`, key)
	return true
}

func sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, maxHubBodyBytes+1))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := time.Now().Unix()
	s.cleanupExpired(now)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "rng failure")
		return
	}
	nh := sha256.Sum256(nonce[:])
	_, err := s.db.Exec(`INSERT INTO challenges(nonce_hash, expires_at, used) VALUES(?, ?, 0)`,
		hex.EncodeToString(nh[:]), now+challengeTTLSeconds)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nonce": hex.EncodeToString(nonce[:])})
}

func (s *Server) consumeNonce(nonceHex string, now int64) ([]byte, error) {
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 16 {
		return nil, errors.New("invalid nonce")
	}
	nh := sha256.Sum256(nonce)
	nhHex := hex.EncodeToString(nh[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	var exp int64
	var used int
	err = s.db.QueryRow(`SELECT expires_at, used FROM challenges WHERE nonce_hash = ?`, nhHex).Scan(&exp, &used)
	if err != nil || used != 0 || now > exp {
		return nil, errors.New("nonce expired, unknown, or reused")
	}
	res, err := s.db.Exec(`UPDATE challenges SET used = 1 WHERE nonce_hash = ? AND used = 0`, nhHex)
	if err != nil {
		return nil, err
	}
	aff, _ := res.RowsAffected()
	if aff != 1 {
		return nil, errors.New("nonce replay")
	}
	return nonce, nil
}

// BuildHubRequestSignInput returns the exact bytes signed for Sec. 5.5 hub authentication.
func BuildHubRequestSignInput(nonce16 []byte, method, pathAndQuery string, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	var b bytes.Buffer
	b.WriteString("mesh-hub-req-v1")
	b.WriteByte(0x0A)
	b.Write(nonce16)
	b.WriteByte(0x0A)
	b.WriteString(method)
	b.WriteByte(0x0A)
	b.WriteString(pathAndQuery)
	b.WriteByte(0x0A)
	b.Write(bodySum[:])
	return b.Bytes()
}

func (s *Server) verifySignedHubReq(r *http.Request, body []byte, groupID string, requireAdmin bool) (string, error) {
	devID := r.Header.Get("X-Mesh-Device")
	nonceHex := r.Header.Get("X-Mesh-Nonce")
	sigHex := r.Header.Get("X-Mesh-Sig")
	if devID == "" || nonceHex == "" || sigHex == "" {
		return "", errors.New("missing auth headers")
	}
	nonce, err := s.consumeNonce(nonceHex, time.Now().Unix())
	if err != nil {
		return "", err
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return "", errors.New("invalid signature hex")
	}
	_, latestM, err := s.latestActiveManifest(groupID)
	if err != nil {
		return "", errors.New("unknown group")
	}
	var dev *core.ManifestDevice
	for i := range latestM.Devices {
		if latestM.Devices[i].ID == devID {
			dev = &latestM.Devices[i]
			break
		}
	}
	if dev == nil {
		return "", errors.New("device not in manifest")
	}
	var alg, pubHex string
	if requireAdmin {
		if dev.Role != "admin" {
			return "", errors.New("admin role required")
		}
		alg, pubHex = dev.AdminAlg, dev.AdminPub
	} else {
		alg, pubHex = dev.IdentityAlg, dev.IdentityPub
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil {
		return "", errors.New("invalid manifest key")
	}
	msg := BuildHubRequestSignInput(nonce, r.Method, r.URL.RequestURI(), body)
	if !core.VerifyApp(alg, pub, msg, sig) {
		return "", errors.New("invalid request signature")
	}
	return devID, nil
}

func (s *Server) latestActiveManifest(groupID string) (*core.SignedManifest, *core.Manifest, error) {
	var payload []byte
	var sigsJSON string
	err := s.db.QueryRow(
		`SELECT payload, signatures FROM manifests WHERE group_id = ? AND status = 'active' ORDER BY version DESC LIMIT 1`,
		groupID,
	).Scan(&payload, &sigsJSON)
	if err != nil {
		return nil, nil, err
	}
	var sigs []core.ManifestSignature
	if err := json.Unmarshal([]byte(sigsJSON), &sigs); err != nil {
		return nil, nil, err
	}
	m, err := core.ParseManifestStrict(payload)
	if err != nil {
		return nil, nil, err
	}
	return &core.SignedManifest{Payload: payload, Signatures: sigs}, m, nil
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := time.Now().Unix()
	if !s.checkRateLimit("create_group:"+sourceIP(r), maxAttemptsPerIPPerHr, 3600, now) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	body, err := readLimitedBody(r)
	if err != nil || len(body) > maxHubBodyBytes {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	var sm core.SignedManifest
	if err := json.Unmarshal(body, &sm); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid manifest envelope")
		return
	}
	m, err := core.ValidateManifest(&sm, nil, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid initial manifest")
		return
	}
	sigsB, _ := json.Marshal(sm.Signatures)
	tx, err := s.db.Begin()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO groups(group_id, created_at) VALUES(?, ?)`, m.GroupID, now); err != nil {
		writeErr(w, http.StatusConflict, "group exists")
		return
	}
	if _, err := tx.Exec(
		`INSERT INTO manifests(group_id, version, kind, status, payload, signatures, received_at) VALUES(?, 1, 'normal', 'active', ?, ?, ?)`,
		m.GroupID, sm.Payload, string(sigsB), now,
	); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"group_id": m.GroupID, "version": 1})
}

func (s *Server) handleGroupSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/groups/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	groupID := parts[0]
	sub := parts[1]

	switch sub {
	case "manifests":
		s.handleManifests(w, r, groupID)
	case "recovery":
		s.handleRecovery(w, r, groupID)
	case "invites":
		s.handleInvites(w, r, groupID)
	case "join-requests":
		if len(parts) == 4 && parts[3] == "approve" {
			s.handleApproveJoin(w, r, groupID, parts[2])
			return
		}
		s.handleJoinRequests(w, r, groupID)
	case "devices":
		if len(parts) == 3 && parts[2] == "seen" {
			s.handleDevicesSeen(w, r, groupID)
			return
		}
		writeErr(w, http.StatusNotFound, "not found")
	case "tombstones":
		s.handleTombstones(w, r, groupID)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleManifests(w http.ResponseWriter, r *http.Request, groupID string) {
	switch r.Method {
	case http.MethodGet:
		if _, err := s.verifySignedHubReq(r, nil, groupID, false); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fromVer := uint64(1)
		if q := r.URL.Query().Get("from"); q != "" {
			v, err := strconv.ParseUint(q, 10, 64)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid from")
				return
			}
			fromVer = v
		}
		rows, err := s.db.Query(
			`SELECT payload, signatures FROM manifests WHERE group_id = ? AND status = 'active' AND version >= ? ORDER BY version ASC`,
			groupID, fromVer,
		)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		defer rows.Close()
		var out []core.SignedManifest
		for rows.Next() {
			var payload []byte
			var sigsJSON string
			if err := rows.Scan(&payload, &sigsJSON); err != nil {
				writeErr(w, http.StatusInternalServerError, "db error")
				return
			}
			var sigs []core.ManifestSignature
			_ = json.Unmarshal([]byte(sigsJSON), &sigs)
			out = append(out, core.SignedManifest{Payload: payload, Signatures: sigs})
		}
		writeJSON(w, http.StatusOK, map[string]any{"manifests": out})

	case http.MethodPut:
		body, err := readLimitedBody(r)
		if err != nil || len(body) > maxHubBodyBytes {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
		if _, err := s.verifySignedHubReq(r, body, groupID, true); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var sm core.SignedManifest
		if err := json.Unmarshal(body, &sm); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid envelope")
			return
		}
		prevSM, prevM, err := s.latestActiveManifest(groupID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "group not found")
			return
		}
		m, err := core.ValidateManifest(&sm, prevSM, prevM)
		if err != nil || m.Kind != core.ManifestKindNormal {
			writeErr(w, http.StatusBadRequest, "manifest validation failed")
			return
		}
		sigsB, _ := json.Marshal(sm.Signatures)
		_, err = s.db.Exec(
			`INSERT OR REPLACE INTO manifests(group_id, version, kind, status, payload, signatures, received_at) VALUES(?, ?, 'normal', 'active', ?, ?, ?)`,
			groupID, m.Version, sm.Payload, string(sigsB), time.Now().Unix(),
		)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"version": m.Version})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request, groupID string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := time.Now().Unix()
	if !s.checkRateLimit("recovery:"+sourceIP(r), maxAttemptsPerIPPerHr, 3600, now) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	body, err := readLimitedBody(r)
	if err != nil || len(body) > maxHubBodyBytes {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	var sm core.SignedManifest
	if err := json.Unmarshal(body, &sm); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid envelope")
		return
	}
	prevSM, prevM, err := s.latestActiveManifest(groupID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "group not found")
		return
	}
	m, err := core.ValidateManifest(&sm, prevSM, prevM)
	if err != nil || m.Kind != core.ManifestKindRecovery {
		writeErr(w, http.StatusBadRequest, "invalid recovery manifest")
		return
	}
	sigsB, _ := json.Marshal(sm.Signatures)
	_, err = s.db.Exec(
		`INSERT INTO manifests(group_id, version, kind, status, payload, signatures, received_at) VALUES(?, ?, 'recovery', 'pending_recovery', ?, ?, ?)`,
		groupID, m.Version, sm.Payload, string(sigsB), now,
	)
	if err != nil {
		writeErr(w, http.StatusConflict, "version conflict")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"version": m.Version, "status": "pending_recovery"})
}

func (s *Server) handleInvites(w http.ResponseWriter, r *http.Request, groupID string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	adminID, err := s.verifySignedHubReq(r, nil, groupID, true)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	now := time.Now().Unix()
	s.cleanupExpired(now)

	var tok [16]byte
	var invID [16]byte
	_, _ = rand.Read(tok[:])
	_, _ = rand.Read(invID[:])
	th := sha256.Sum256(tok[:])
	_, err = s.db.Exec(
		`INSERT INTO invites(id, group_id, created_by, token_hash, max_uses, used, expires_at) VALUES(?, ?, ?, ?, 1, 0, ?)`,
		hex.EncodeToString(invID[:]), groupID, adminID, hex.EncodeToString(th[:]), now+inviteTTLSeconds,
	)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite_id":  hex.EncodeToString(invID[:]),
		"token":      hex.EncodeToString(tok[:]),
		"expires_at": now + inviteTTLSeconds,
	})
}

func (s *Server) handleJoinRequests(w http.ResponseWriter, r *http.Request, groupID string) {
	now := time.Now().Unix()
	s.cleanupExpired(now)
	switch r.Method {
	case http.MethodGet:
		if _, err := s.verifySignedHubReq(r, nil, groupID, true); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		rows, err := s.db.Query(
			`SELECT id, new_identity_pub, alg, name, platform, code, status, created_at, expires_at FROM join_requests WHERE group_id = ?`,
			groupID,
		)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		defer rows.Close()
		var list []map[string]any
		for rows.Next() {
			var id, pub, alg, name, plat, code, status string
			var ca, ea int64
			if err := rows.Scan(&id, &pub, &alg, &name, &plat, &code, &status, &ca, &ea); err != nil {
				continue
			}
			list = append(list, map[string]any{
				"id": id, "new_identity_pub": pub, "alg": alg, "name": name,
				"platform": plat, "code": code, "status": status, "created_at": ca, "expires_at": ea,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"join_requests": list})

	case http.MethodPost:
		if !s.checkRateLimit("join:"+sourceIP(r), maxAttemptsPerIPPerHr, 3600, now) {
			writeErr(w, http.StatusTooManyRequests, "rate limited")
			return
		}
		body, err := readLimitedBody(r)
		if err != nil || len(body) > maxHubBodyBytes {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
		var req struct {
			TokenHex    string `json:"token"`
			IdentityPub string `json:"new_identity_pub"`
			Alg         string `json:"alg"`
			Name        string `json:"name"`
			Platform    string `json:"platform"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		tok, err := hex.DecodeString(req.TokenHex)
		if err != nil || len(tok) != 16 {
			writeErr(w, http.StatusBadRequest, "invalid token")
			return
		}
		th := sha256.Sum256(tok)
		thHex := hex.EncodeToString(th[:])

		var invGrp, createdBy string
		var used int
		var exp int64
		err = s.db.QueryRow(`SELECT group_id, created_by, used, expires_at FROM invites WHERE token_hash = ?`, thHex).
			Scan(&invGrp, &createdBy, &used, &exp)
		if err != nil || invGrp != groupID || used != 0 || now > exp {
			writeErr(w, http.StatusForbidden, "invalid or expired invite")
			return
		}
		var pending int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM join_requests WHERE group_id = ? AND status = 'pending'`, groupID).Scan(&pending)
		if pending >= maxPendingJoinsPerGrp {
			writeErr(w, http.StatusTooManyRequests, "too many pending join requests")
			return
		}
		pubBytes, err := hex.DecodeString(req.IdentityPub)
		if err != nil || (req.Alg != core.AlgEd25519 && req.Alg != core.AlgP256) {
			writeErr(w, http.StatusBadRequest, "invalid identity key")
			return
		}
		adminIDBytes, err := hex.DecodeString(createdBy)
		if err != nil || len(adminIDBytes) != 32 {
			writeErr(w, http.StatusInternalServerError, "invalid admin id")
			return
		}
		code, err := core.ComputeJoinCode(tok, req.Alg, pubBytes, adminIDBytes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "cannot compute join code")
			return
		}
		var reqID [16]byte
		_, _ = rand.Read(reqID[:])
		idHex := hex.EncodeToString(reqID[:])
		_, err = s.db.Exec(
			`INSERT INTO join_requests(id, group_id, token_hash, new_identity_pub, alg, name, platform, code, status, created_at, expires_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
			idHex, groupID, thHex, req.IdentityPub, req.Alg, req.Name, req.Platform, code, now, exp,
		)
		if err != nil {
			writeErr(w, http.StatusConflict, "duplicate join request for token")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"request_id": idHex, "code": code})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleApproveJoin(w http.ResponseWriter, r *http.Request, groupID, reqID string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, err := s.verifySignedHubReq(r, nil, groupID, true); err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var th string
	err := s.db.QueryRow(`SELECT token_hash FROM join_requests WHERE id = ? AND group_id = ? AND status = 'pending'`, reqID, groupID).Scan(&th)
	if err != nil {
		writeErr(w, http.StatusNotFound, "pending request not found")
		return
	}
	_, _ = s.db.Exec(`UPDATE join_requests SET status = 'approved' WHERE id = ?`, reqID)
	_, _ = s.db.Exec(`UPDATE invites SET used = 1 WHERE token_hash = ?`, th)
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) handleEnrolOffers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := time.Now().Unix()
	s.cleanupExpired(now)
	ip := sourceIP(r)
	if !s.checkRateLimit("enrol:"+ip, maxAttemptsPerIPPerHr, 3600, now) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var active int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM enrol_offers WHERE source_ip = ? AND status = 'pending'`, ip).Scan(&active)
	if active >= maxActiveOffersPerIP {
		writeErr(w, http.StatusTooManyRequests, "too many active offers")
		return
	}
	body, err := readLimitedBody(r)
	if err != nil || len(body) > maxHubBodyBytes {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	var req struct {
		IdentityPub string `json:"identity_pub"`
		Alg         string `json:"alg"`
		Name        string `json:"name"`
		Platform    string `json:"platform"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	var offerBytes [8]byte
	_, _ = rand.Read(offerBytes[:])
	offerID := hex.EncodeToString(offerBytes[:])
	_, err = s.db.Exec(
		`INSERT INTO enrol_offers(offer_id, identity_pub, alg, name, platform, status, group_id, source_ip, created_at, expires_at)
		 VALUES(?, ?, ?, ?, ?, 'pending', '', ?, ?, ?)`,
		offerID, req.IdentityPub, req.Alg, req.Name, req.Platform, ip, now, now+enrolOfferTTLSeconds,
	)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"offer_id": offerID, "expires_at": now + enrolOfferTTLSeconds})
}

func (s *Server) handleEnrolOfferSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/enrol-offers/")
	parts := strings.Split(rest, "/")
	offerID := parts[0]
	now := time.Now().Unix()
	s.cleanupExpired(now)

	if len(parts) == 2 && parts[1] == "approve" && r.Method == http.MethodPost {
		body, err := readLimitedBody(r)
		if err != nil || len(body) > maxHubBodyBytes {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
		var req struct {
			GroupID string `json:"group_id"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.GroupID == "" {
			writeErr(w, http.StatusBadRequest, "group_id required")
			return
		}
		if _, err := s.verifySignedHubReq(r, body, req.GroupID, true); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		res, err := s.db.Exec(`UPDATE enrol_offers SET status = 'approved', group_id = ? WHERE offer_id = ? AND status = 'pending'`, req.GroupID, offerID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		if aff, _ := res.RowsAffected(); aff != 1 {
			writeErr(w, http.StatusNotFound, "offer not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		nonceHex := r.Header.Get("X-Mesh-Nonce")
		sigHex := r.Header.Get("X-Mesh-Sig")
		if nonceHex == "" || sigHex == "" {
			writeErr(w, http.StatusUnauthorized, "missing offer auth headers")
			return
		}
		nonce, err := s.consumeNonce(nonceHex, now)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid nonce")
			return
		}
		var pubHex, alg, status, groupID string
		err = s.db.QueryRow(`SELECT identity_pub, alg, status, group_id FROM enrol_offers WHERE offer_id = ?`, offerID).
			Scan(&pubHex, &alg, &status, &groupID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "offer not found")
			return
		}
		pub, _ := hex.DecodeString(pubHex)
		sig, _ := hex.DecodeString(sigHex)
		msg := BuildHubRequestSignInput(nonce, r.Method, r.URL.RequestURI(), nil)
		if !core.VerifyApp(alg, pub, msg, sig) {
			writeErr(w, http.StatusUnauthorized, "invalid offer signature")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": status, "group_id": groupID})
		return
	}

	writeErr(w, http.StatusNotFound, "not found")
}

func (s *Server) handleDevicesSeen(w http.ResponseWriter, r *http.Request, groupID string) {
	switch r.Method {
	case http.MethodPost:
		body, err := readLimitedBody(r)
		if err != nil || len(body) > maxHubBodyBytes {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
		devID, err := s.verifySignedHubReq(r, body, groupID, false)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var req struct {
			AddrHint  string `json:"addr_hint"`
			PushToken string `json:"push_token"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		_, err = s.db.Exec(
			`INSERT OR REPLACE INTO devices_seen(group_id, device_id, last_seen, addr_hint, push_token) VALUES(?, ?, ?, ?, ?)`,
			groupID, devID, time.Now().Unix(), req.AddrHint, req.PushToken,
		)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	case http.MethodGet:
		if _, err := s.verifySignedHubReq(r, nil, groupID, false); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		rows, err := s.db.Query(`SELECT device_id, last_seen, addr_hint FROM devices_seen WHERE group_id = ?`, groupID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var id, addr string
			var ls int64
			if err := rows.Scan(&id, &ls, &addr); err == nil {
				out = append(out, map[string]any{"device_id": id, "last_seen": ls, "addr_hint": addr})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": out})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTombstones(w http.ResponseWriter, r *http.Request, groupID string) {
	switch r.Method {
	case http.MethodGet:
		var msg string
		var ra int64
		err := s.db.QueryRow(`SELECT destroy_message, received_at FROM tombstones WHERE group_id = ?`, groupID).Scan(&msg, &ra)
		if err == sql.ErrNoRows {
			writeJSON(w, http.StatusOK, map[string]any{"exists": false})
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"exists": true, "destroy_message": msg, "received_at": ra})

	case http.MethodPost:
		body, err := readLimitedBody(r)
		if err != nil || len(body) > maxHubBodyBytes {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
		var req struct {
			SignatureHex string `json:"signature_hex"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		sig, err := hex.DecodeString(req.SignatureHex)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid signature")
			return
		}
		gidBytes, err := hex.DecodeString(groupID)
		if err != nil || len(gidBytes) != 16 {
			writeErr(w, http.StatusBadRequest, "invalid group_id")
			return
		}
		_, latestM, err := s.latestActiveManifest(groupID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "group not found")
			return
		}
		lockPub, _ := hex.DecodeString(latestM.Lock.Pub)
		msg := append([]byte("mesh-destroy-v1"), gidBytes...)
		if !core.VerifyApp(core.AlgEd25519, lockPub, msg, sig) {
			writeErr(w, http.StatusUnauthorized, "invalid destroy signature")
			return
		}
		_, _ = s.db.Exec(`INSERT OR REPLACE INTO tombstones(group_id, destroy_message, received_at) VALUES(?, ?, ?)`,
			groupID, string(body), time.Now().Unix())
		writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

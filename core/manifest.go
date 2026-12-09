package core

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxManifestBytes = 64 * 1024
	ManifestStateActive = "active"
	ManifestKindNormal   = "normal"
	ManifestKindRecovery = "recovery"
)

// ManifestSignature signs the exact UTF-8 payload bytes.
type ManifestSignature struct {
	SignerID string `json:"signer_id"`
	Alg      string `json:"alg"`
	SigHex   string `json:"sig_hex"`
}

// SignedManifest pairs the exact signed payload bytes with its signatures.
type SignedManifest struct {
	Payload    []byte              `json:"payload"`
	Signatures []ManifestSignature `json:"signatures"`
}

// Manifest is the strict JSON structure inside SignedManifest.Payload.
type Manifest struct {
	V           int              `json:"v"`
	GroupID     string           `json:"group_id"`
	Version     uint64           `json:"version"`
	PrevHash    string           `json:"prev_hash"`
	CreatedAt   string           `json:"created_at"`
	State       string           `json:"state"`
	Kind        string           `json:"kind"`
	HubPin      string           `json:"hub_pin"`
	Devices     []ManifestDevice `json:"devices"`
	Permissions []PermissionRule `json:"permissions"`
	RecoveryPub string           `json:"recovery_pub"`
	Lock        LockConfig       `json:"lock"`
	EffectiveAt string           `json:"effective_at,omitempty"`
}

// ManifestDevice describes one enrolled device in the manifest.
type ManifestDevice struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	IdentityPub string `json:"identity_pub"`
	IdentityAlg string `json:"identity_alg"`
	AdminPub    string `json:"admin_pub,omitempty"`
	AdminAlg    string `json:"admin_alg,omitempty"`
	Role        string `json:"role"`
	Platform    string `json:"platform"`
}

// PermissionRule grants capabilities from source to target inside root aliases.
type PermissionRule struct {
	Target       string   `json:"target"`
	Source       string   `json:"source"`
	Capabilities []string `json:"capabilities"`
	RootAliases  []string `json:"root_aliases"`
}

// LockConfig holds the Argon2id parameters and Ed25519 public key for group destruction.
type LockConfig struct {
	Pub       string `json:"pub"`
	SaltHex   string `json:"salt_hex"`
	MemoryKiB uint32 `json:"memory_kib"`
	Passes    uint32 `json:"passes"`
	Lanes     uint8  `json:"lanes"`
}

// SignManifestPayload signs raw UTF-8 manifest payload bytes with signerID/alg/signer.
func SignManifestPayload(payload []byte, signerID, alg string, signer crypto.Signer) (ManifestSignature, error) {
	sig, err := SignApp(alg, signer, payload)
	if err != nil {
		return ManifestSignature{}, err
	}
	return ManifestSignature{
		SignerID: signerID,
		Alg:      alg,
		SigHex:   hex.EncodeToString(sig),
	}, nil
}

// ParseManifestStrict parses raw UTF-8 JSON bytes rejecting >64 KiB, duplicate keys,
// unknown fields, and trailing data.
func ParseManifestStrict(payload []byte) (*Manifest, error) {
	if len(payload) == 0 || len(payload) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest size %d out of bounds [1..%d]", len(payload), MaxManifestBytes)
	}
	if err := checkNoDuplicateJSONKeys(payload); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("strict manifest decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after manifest JSON")
	}
	return &m, nil
}

func checkNoDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return checkJSONValue(dec)
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("expected closing '}'")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("expected closing ']'")
		}
	}
	return nil
}

// ValidateManifest validates a SignedManifest against prev (nil only for version 1)
// following Section 4.3 and Section 5.2.
func ValidateManifest(sm *SignedManifest, prev *SignedManifest, prevParsed *Manifest) (*Manifest, error) {
	if sm == nil || len(sm.Signatures) == 0 || len(sm.Signatures) > 32 {
		return nil, errors.New("manifest must have between 1 and 32 signatures")
	}
	if len(sm.Payload) == 0 || len(sm.Payload) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest payload size %d out of bounds", len(sm.Payload))
	}

	// Verify signature(s) over exact payload bytes before trusting parsed content when prev exists.
	if prev != nil && prevParsed != nil {
		if !verifyAgainstPrev(sm, prevParsed) {
			return nil, errors.New("manifest signature verification failed against previous manifest")
		}
	}

	m, err := ParseManifestStrict(sm.Payload)
	if err != nil {
		return nil, err
	}
	if err := validateManifestFields(m); err != nil {
		return nil, err
	}

	if prev == nil {
		if m.Version != 1 {
			return nil, fmt.Errorf("initial manifest version must be 1, got %d", m.Version)
		}
		if m.PrevHash != "" {
			return nil, errors.New("initial manifest prev_hash must be empty")
		}
		if m.Kind != ManifestKindNormal {
			return nil, errors.New("initial manifest kind must be normal")
		}
		// Self-verify v1 against its own admin(s).
		if !verifyAgainstAdmins(sm.Payload, sm.Signatures, m.Devices) {
			return nil, errors.New("initial manifest signature verification failed")
		}
		return m, nil
	}

	if m.GroupID != prevParsed.GroupID {
		return nil, errors.New("group_id mismatch")
	}
	if m.Version != prevParsed.Version+1 {
		return nil, fmt.Errorf("version rollback or gap: got %d, expected %d", m.Version, prevParsed.Version+1)
	}
	prevSum := sha256.Sum256(prev.Payload)
	if m.PrevHash != hex.EncodeToString(prevSum[:]) {
		return nil, errors.New("prev_hash mismatch")
	}
	if m.Kind == ManifestKindRecovery {
		if m.RecoveryPub == prevParsed.RecoveryPub {
			return nil, errors.New("recovery manifest must rotate recovery_pub")
		}
		if _, err := time.Parse(time.RFC3339, m.EffectiveAt); err != nil {
			return nil, fmt.Errorf("invalid effective_at: %w", err)
		}
	}
	return m, nil
}

func verifyAgainstPrev(sm *SignedManifest, prev *Manifest) bool {
	// We peek at kind using strict parse only after verifying signature? No—check signatures
	// against prev.Devices (admin_pub) OR prev.RecoveryPub, then ensure kind matches signer type!
	adminOK := verifyAgainstAdmins(sm.Payload, sm.Signatures, prev.Devices)
	recOK := verifyAgainstRecoveryPub(sm.Payload, sm.Signatures, prev.RecoveryPub)
	if !adminOK && !recOK {
		return false
	}
	m, err := ParseManifestStrict(sm.Payload)
	if err != nil {
		return false
	}
	switch m.Kind {
	case ManifestKindNormal:
		return adminOK
	case ManifestKindRecovery:
		return recOK
	default:
		return false
	}
}

func verifyAgainstAdmins(payload []byte, sigs []ManifestSignature, devices []ManifestDevice) bool {
	admins := make(map[string]ManifestDevice)
	for _, d := range devices {
		if d.Role == "admin" && d.AdminPub != "" {
			admins[d.ID] = d
		}
	}
	for _, s := range sigs {
		adm, ok := admins[s.SignerID]
		if !ok || s.Alg != adm.AdminAlg {
			continue
		}
		pub, err := hex.DecodeString(adm.AdminPub)
		if err != nil {
			continue
		}
		sig, err := hex.DecodeString(s.SigHex)
		if err != nil {
			continue
		}
		if VerifyApp(adm.AdminAlg, pub, payload, sig) {
			return true
		}
	}
	return false
}

func verifyAgainstRecoveryPub(payload []byte, sigs []ManifestSignature, recoveryPubHex string) bool {
	pub, err := hex.DecodeString(recoveryPubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	for _, s := range sigs {
		if s.Alg != AlgEd25519 {
			continue
		}
		sig, err := hex.DecodeString(s.SigHex)
		if err != nil {
			continue
		}
		if VerifyApp(AlgEd25519, pub, payload, sig) {
			return true
		}
	}
	return false
}

func validateManifestFields(m *Manifest) error {
	if m.V != 1 {
		return fmt.Errorf("unsupported manifest format v=%d", m.V)
	}
	if !isLowerHexLen(m.GroupID, 32) {
		return errors.New("invalid group_id (expected 32 lowercase hex chars)")
	}
	if !isLowerHexLen(m.HubPin, 64) {
		return errors.New("invalid hub_pin (expected 64 lowercase hex chars)")
	}
	if m.State != ManifestStateActive {
		return fmt.Errorf("invalid state %q", m.State)
	}
	if m.Kind != ManifestKindNormal && m.Kind != ManifestKindRecovery {
		return fmt.Errorf("invalid kind %q", m.Kind)
	}
	recPub, err := hex.DecodeString(m.RecoveryPub)
	if err != nil || len(recPub) != ed25519.PublicKeySize {
		return errors.New("invalid recovery_pub")
	}
	lockPub, err := hex.DecodeString(m.Lock.Pub)
	if err != nil || len(lockPub) != ed25519.PublicKeySize {
		return errors.New("invalid lock.pub")
	}
	salt, err := hex.DecodeString(m.Lock.SaltHex)
	if err != nil {
		return errors.New("invalid lock.salt_hex")
	}
	if err := ValidateArgon2Params(m.Lock.MemoryKiB, m.Lock.Passes, m.Lock.Lanes, len(salt)); err != nil {
		return err
	}
	if len(m.Devices) == 0 || len(m.Devices) > 256 {
		return errors.New("devices count out of bounds")
	}
	seenIDs := make(map[string]struct{}, len(m.Devices))
	adminCount := 0
	for _, d := range m.Devices {
		if d.Name == "" || len(d.Name) > 64 {
			return fmt.Errorf("invalid device name %q", d.Name)
		}
		if d.Platform != "linux" && d.Platform != "windows" && d.Platform != "android" {
			return fmt.Errorf("invalid platform %q", d.Platform)
		}
		idPub, err := hex.DecodeString(d.IdentityPub)
		if err != nil {
			return fmt.Errorf("invalid identity_pub for %s", d.Name)
		}
		if err := validatePubLen(d.IdentityAlg, idPub); err != nil {
			return err
		}
		expectedID := ComputeDeviceID(d.IdentityAlg, idPub)
		if d.ID != expectedID {
			return fmt.Errorf("device id mismatch for %s", d.Name)
		}
		if _, dup := seenIDs[d.ID]; dup {
			return fmt.Errorf("duplicate device id %s", d.ID)
		}
		seenIDs[d.ID] = struct{}{}

		switch d.Role {
		case "admin":
			adminCount++
			admPub, err := hex.DecodeString(d.AdminPub)
			if err != nil {
				return fmt.Errorf("invalid admin_pub for %s", d.Name)
			}
			if err := validatePubLen(d.AdminAlg, admPub); err != nil {
				return err
			}
			if bytes.Equal(admPub, idPub) && d.AdminAlg == d.IdentityAlg {
				return errors.New("S22 violation: admin_pub must differ from identity_pub")
			}
		case "member":
			if d.AdminPub != "" || d.AdminAlg != "" {
				return errors.New("member must not have admin_pub")
			}
		default:
			return fmt.Errorf("invalid role %q", d.Role)
		}
	}
	if adminCount < 1 {
		return errors.New("manifest must contain at least one admin")
	}
	return nil
}

func validatePubLen(alg string, pub []byte) error {
	switch alg {
	case AlgEd25519:
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid ed25519 pubkey length")
		}
	case AlgP256:
		if len(pub) != 65 || pub[0] != 0x04 {
			return errors.New("invalid p256 uncompressed pubkey")
		}
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
	return nil
}

func isLowerHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// PeerSetFromManifest builds a PeerSet containing all identity Device IDs in m.
func PeerSetFromManifest(m *Manifest) *PeerSet {
	ids := make([]string, 0, len(m.Devices))
	for _, d := range m.Devices {
		ids = append(ids, d.ID)
	}
	return NewPeerSet(ids...)
}

// ManifestStore persists the highest accepted manifest on disk with rollback protection (S6).
type ManifestStore struct {
	path string
}

// NewManifestStore creates a ManifestStore backed by path.
func NewManifestStore(path string) *ManifestStore {
	return &ManifestStore{path: path}
}

// Load reads and parses the stored SignedManifest from disk, if present.
func (s *ManifestStore) Load() (*SignedManifest, *Manifest, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, nil, err
	}
	var sm SignedManifest
	if err := json.Unmarshal(b, &sm); err != nil {
		return nil, nil, err
	}
	m, err := ParseManifestStrict(sm.Payload)
	if err != nil {
		return nil, nil, err
	}
	return &sm, m, nil
}

// AcceptChain validates and applies a sequential slice of manifests [stored+1 .. target] (5.3).
func (s *ManifestStore) AcceptChain(chain []*SignedManifest) (*SignedManifest, *Manifest, error) {
	if len(chain) == 0 {
		return nil, nil, errors.New("empty manifest chain")
	}
	curSM, curM, err := s.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if errors.Is(err, os.ErrNotExist) {
		curSM = nil
		curM = nil
	}

	for _, nextSM := range chain {
		nextM, err := ValidateManifest(nextSM, curSM, curM)
		if err != nil {
			return nil, nil, err
		}
		if nextM.Kind == ManifestKindRecovery {
			return nil, nil, errors.New("pending recovery manifest cannot be accepted directly into active store before effective_at")
		}
		curSM = nextSM
		curM = nextM
	}

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, nil, err
	}
	out, err := json.Marshal(curSM)
	if err != nil {
		return nil, nil, err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return nil, nil, err
	}
	return curSM, curM, nil
}

// FormatHubPinWords returns the 8-word BIP-39 fingerprint for a canonical alg+pubkey.
func FormatHubPinWords(alg string, pub []byte) (string, error) {
	words, err := FingerprintWords(alg, pub)
	if err != nil {
		return "", err
	}
	return strings.Join(words, " "), nil
}

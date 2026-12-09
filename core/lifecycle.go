package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// DestroyMessage is the self-verifying Lock payload (Sec. 6.8).
type DestroyMessage struct {
	GroupID      string `json:"group_id"`
	SignatureHex string `json:"signature_hex"`
}

// BuildDestroyMessage signs "mesh-destroy-v1" || group_id_16B with lockPriv.
func BuildDestroyMessage(groupIDHex string, lockPriv ed25519.PrivateKey) (DestroyMessage, error) {
	gid, err := hex.DecodeString(groupIDHex)
	if err != nil || len(gid) != 16 {
		return DestroyMessage{}, errors.New("invalid group_id")
	}
	msg := append([]byte("mesh-destroy-v1"), gid...)
	sig, err := SignApp(AlgEd25519, lockPriv, msg)
	if err != nil {
		return DestroyMessage{}, err
	}
	return DestroyMessage{
		GroupID:      groupIDHex,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// VerifyDestroyMessage checks dm against lock.pub in the current trusted manifest m.
func VerifyDestroyMessage(m *Manifest, dm DestroyMessage) error {
	if m == nil || dm.GroupID != m.GroupID {
		return errors.New("destroy group_id mismatch")
	}
	gid, err := hex.DecodeString(dm.GroupID)
	if err != nil || len(gid) != 16 {
		return errors.New("invalid group_id")
	}
	lockPub, err := hex.DecodeString(m.Lock.Pub)
	if err != nil || len(lockPub) != ed25519.PublicKeySize {
		return errors.New("invalid lock.pub")
	}
	sig, err := hex.DecodeString(dm.SignatureHex)
	if err != nil {
		return errors.New("invalid destroy signature hex")
	}
	msg := append([]byte("mesh-destroy-v1"), gid...)
	if !VerifyApp(AlgEd25519, lockPub, msg, sig) {
		return errors.New("invalid destroy signature")
	}
	return nil
}

// TombstoneStore persists destroyed group_ids and wipes local group state.
type TombstoneStore struct {
	path string
}

// NewTombstoneStore initializes a TombstoneStore at path.
func NewTombstoneStore(path string) *TombstoneStore {
	return &TombstoneStore{path: path}
}

func (ts *TombstoneStore) loadMap() (map[string]DestroyMessage, error) {
	b, err := os.ReadFile(ts.path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]DestroyMessage), nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]DestroyMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = make(map[string]DestroyMessage)
	}
	return m, nil
}

// IsDestroyed reports whether groupID has a recorded tombstone.
func (ts *TombstoneStore) IsDestroyed(groupID string) (bool, error) {
	m, err := ts.loadMap()
	if err != nil {
		return false, err
	}
	_, ok := m[groupID]
	return ok, nil
}

// AcceptDestroy verifies dm against curM, records the tombstone, and wipes wipePaths.
func (ts *TombstoneStore) AcceptDestroy(curM *Manifest, dm DestroyMessage, wipePaths ...string) error {
	if err := VerifyDestroyMessage(curM, dm); err != nil {
		return err
	}
	m, err := ts.loadMap()
	if err != nil {
		return err
	}
	m[dm.GroupID] = dm
	if err := os.MkdirAll(filepath.Dir(ts.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(ts.path, b, 0o600); err != nil {
		return err
	}
	for _, p := range wipePaths {
		if p != "" {
			_ = os.Remove(p)
		}
	}
	return nil
}

// RecoveryManager tracks a pending recovery manifest until effective_at or admin cancellation.
type RecoveryManager struct {
	PendingSM     *SignedManifest
	PendingParsed *Manifest
	EffectiveAt   time.Time
}

// Stage validates and holds a kind=recovery manifest until EffectiveAt.
func (rm *RecoveryManager) Stage(recSM, prevSM *SignedManifest, prevM *Manifest) error {
	m, err := ValidateManifest(recSM, prevSM, prevM)
	if err != nil {
		return err
	}
	if m.Kind != ManifestKindRecovery {
		return errors.New("expected recovery manifest")
	}
	eff, err := time.Parse(time.RFC3339, m.EffectiveAt)
	if err != nil {
		return err
	}
	rm.PendingSM = recSM
	rm.PendingParsed = m
	rm.EffectiveAt = eff
	return nil
}

// CancelIfAdminBeats validates an admin-signed normal manifest at the same version
// and discards any pending recovery (Sec. 5.2 rule 7).
func (rm *RecoveryManager) CancelIfAdminBeats(adminSM, prevSM *SignedManifest, prevM *Manifest) (*Manifest, error) {
	m, err := ValidateManifest(adminSM, prevSM, prevM)
	if err != nil {
		return nil, err
	}
	if m.Kind != ManifestKindNormal {
		return nil, errors.New("expected admin-signed normal manifest")
	}
	if rm.PendingParsed != nil && m.Version == rm.PendingParsed.Version {
		rm.PendingSM = nil
		rm.PendingParsed = nil
		rm.EffectiveAt = time.Time{}
	}
	return m, nil
}

// Ready reports whether a staged recovery manifest has reached effective_at.
func (rm *RecoveryManager) Ready(now time.Time) bool {
	return rm.PendingSM != nil && !now.Before(rm.EffectiveAt)
}

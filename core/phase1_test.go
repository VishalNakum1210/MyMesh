package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestManifestPayload(t *testing.T, groupID string, ver uint64, prevHash, kind, recPub string, lock LockConfig, devs []ManifestDevice) []byte {
	t.Helper()
	m := Manifest{
		V:           1,
		GroupID:     groupID,
		Version:     ver,
		PrevHash:    prevHash,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		State:       ManifestStateActive,
		Kind:        kind,
		HubPin:      strings.Repeat("ab", 32),
		Devices:     devs,
		Permissions: []PermissionRule{},
		RecoveryPub: recPub,
		Lock:        lock,
	}
	if kind == ManifestKindRecovery {
		m.EffectiveAt = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return b
}

func TestEmergencyAndLockKeysAndKeystore(t *testing.T) {
	words, recPriv, recPub, err := GenerateEmergencyKey()
	if err != nil {
		t.Fatalf("GenerateEmergencyKey: %v", err)
	}
	if len(strings.Fields(words)) != 24 {
		t.Fatalf("expected 24 words, got %d", len(strings.Fields(words)))
	}
	priv2, pub2, err := DeriveEmergencyKeyFromWords(words)
	if err != nil {
		t.Fatalf("DeriveEmergencyKeyFromWords: %v", err)
	}
	if !recPriv.Equal(priv2) || hex.EncodeToString(recPub) != hex.EncodeToString(pub2) {
		t.Fatal("emergency key derivation not deterministic")
	}
	if _, _, err := DeriveEmergencyKeyFromWords("abandon abandon abandon"); err == nil {
		t.Fatal("expected invalid mnemonic to fail")
	}

	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	if _, _, err := DeriveLockKey("short", salt, DefaultArgon2Passes, DefaultArgon2MemoryKiB, DefaultArgon2Lanes); err == nil {
		t.Fatal("expected short password to fail")
	}
	if _, _, err := DeriveLockKey("correct-horse-battery-staple", salt, DefaultArgon2Passes, 16*1024, DefaultArgon2Lanes); err == nil {
		t.Fatal("expected <32 MiB argon2 memory to fail")
	}
	lockPriv, lockPub, err := DeriveLockKey("correct-horse-battery-staple", salt, DefaultArgon2Passes, MinArgon2MemoryKiB, 1)
	if err != nil || len(lockPub) != 32 || len(lockPriv) != 64 {
		t.Fatalf("DeriveLockKey failed: %v", err)
	}

	dir := t.TempDir()
	_, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	admPath := filepath.Join(dir, "admin.key")
	if err := SaveEncryptedAdminKey(admPath, admPriv, "my-strong-passphrase-123"); err != nil {
		t.Fatalf("SaveEncryptedAdminKey: %v", err)
	}
	if _, _, err := LoadEncryptedAdminKey(admPath, "wrong-passphrase-123"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
	gotPriv, _, err := LoadEncryptedAdminKey(admPath, "my-strong-passphrase-123")
	if err != nil || !gotPriv.Equal(admPriv) {
		t.Fatalf("LoadEncryptedAdminKey mismatch: %v", err)
	}
}

func TestEncodingsJoinCodeAndFingerprintWords(t *testing.T) {
	id, err := GenerateIdentity(AlgP256)
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	words, err := FingerprintWords(id.Alg, id.PubBytes)
	if err != nil || len(words) != 8 {
		t.Fatalf("FingerprintWords: (%v, %v)", words, err)
	}
	tok := make([]byte, 16)
	adminID := make([]byte, 32)
	code1, err := ComputeJoinCode(tok, id.Alg, id.PubBytes, adminID)
	if err != nil || len(code1) != 6 {
		t.Fatalf("ComputeJoinCode: (%q, %v)", code1, err)
	}
	code2, _ := ComputeJoinCode(tok, id.Alg, id.PubBytes, adminID)
	if code1 != code2 {
		t.Fatal("join code not deterministic")
	}
}

func TestManifestValidationAndAbuseCases(t *testing.T) {
	adminID, err := GenerateIdentity(AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	memberID, err := GenerateIdentity(AlgP256)
	if err != nil {
		t.Fatal(err)
	}
	_, recPriv, recPub, err := GenerateEmergencyKey()
	if err != nil {
		t.Fatal(err)
	}
	_, _, recPub2, err := GenerateEmergencyKey()
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, err := DeriveLockKey("very-strong-lock-passphrase", salt, DefaultArgon2Passes, MinArgon2MemoryKiB, 1)
	if err != nil {
		t.Fatal(err)
	}

	groupBytes := make([]byte, 16)
	_, _ = rand.Read(groupBytes)
	groupID := hex.EncodeToString(groupBytes)
	lockCfg := LockConfig{
		Pub:       hex.EncodeToString(lockPub),
		SaltHex:   hex.EncodeToString(salt),
		MemoryKiB: MinArgon2MemoryKiB,
		Passes:    DefaultArgon2Passes,
		Lanes:     1,
	}
	devAdmin := ManifestDevice{
		ID:          adminID.DeviceID,
		Name:        "admin-pc",
		IdentityPub: hex.EncodeToString(adminID.PubBytes),
		IdentityAlg: adminID.Alg,
		AdminPub:    hex.EncodeToString(admPub),
		AdminAlg:    AlgEd25519,
		Role:        "admin",
		Platform:    "windows",
	}
	devMember := ManifestDevice{
		ID:          memberID.DeviceID,
		Name:        "linux-srv",
		IdentityPub: hex.EncodeToString(memberID.PubBytes),
		IdentityAlg: memberID.Alg,
		Role:        "member",
		Platform:    "linux",
	}

	p1 := buildTestManifestPayload(t, groupID, 1, "", ManifestKindNormal, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin})
	sig1, err := SignManifestPayload(p1, adminID.DeviceID, AlgEd25519, admPriv)
	if err != nil {
		t.Fatal(err)
	}
	sm1 := &SignedManifest{Payload: p1, Signatures: []ManifestSignature{sig1}}

	store := NewManifestStore(filepath.Join(t.TempDir(), "manifest.json"))
	_, m1, err := store.AcceptChain([]*SignedManifest{sm1})
	if err != nil {
		t.Fatalf("AcceptChain v1: %v", err)
	}

	// Abuse: duplicate JSON keys rejected.
	if _, err := ParseManifestStrict([]byte(`{"v":1,"v":2}`)); err == nil {
		t.Fatal("expected duplicate JSON key to be rejected")
	}
	// Abuse: tampered payload rejected.
	tampered := &SignedManifest{Payload: append([]byte(" "), p1...), Signatures: sm1.Signatures}
	if _, err := ValidateManifest(tampered, nil, nil); err == nil {
		t.Fatal("expected tampered manifest to be rejected")
	}
	// Abuse: signed by identity key instead of admin key rejected.
	badSig, _ := SignManifestPayload(p1, adminID.DeviceID, AlgEd25519, adminID.Signer)
	if _, err := ValidateManifest(&SignedManifest{Payload: p1, Signatures: []ManifestSignature{badSig}}, nil, nil); err == nil {
		t.Fatal("expected manifest signed by identity key to be rejected")
	}

	// Valid v2 adding member.
	sum1 := sha256.Sum256(p1)
	p2 := buildTestManifestPayload(t, groupID, 2, hex.EncodeToString(sum1[:]), ManifestKindNormal, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin, devMember})
	sig2, _ := SignManifestPayload(p2, adminID.DeviceID, AlgEd25519, admPriv)
	sm2 := &SignedManifest{Payload: p2, Signatures: []ManifestSignature{sig2}}

	// Abuse: version rollback (v1 again) rejected by store.
	if _, _, err := store.AcceptChain([]*SignedManifest{sm1}); err == nil {
		t.Fatal("expected rollback to v1 to be rejected")
	}
	// Abuse: version gap (v3 skipping v2) rejected.
	sum2 := sha256.Sum256(p2)
	p3 := buildTestManifestPayload(t, groupID, 3, hex.EncodeToString(sum2[:]), ManifestKindNormal, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin, devMember})
	sig3, _ := SignManifestPayload(p3, adminID.DeviceID, AlgEd25519, admPriv)
	sm3 := &SignedManifest{Payload: p3, Signatures: []ManifestSignature{sig3}}
	if _, _, err := store.AcceptChain([]*SignedManifest{sm3}); err == nil {
		t.Fatal("expected version gap v1->v3 to be rejected")
	}
	// Sequential catch-up [v2, v3] succeeds.
	_, m3, err := store.AcceptChain([]*SignedManifest{sm2, sm3})
	if err != nil || m3.Version != 3 {
		t.Fatalf("AcceptChain [v2, v3] failed: (%v, %v)", m3, err)
	}

	// Abuse: recovery manifest reusing old recovery_pub rejected.
	sum3 := sha256.Sum256(p3)
	pRecBad := buildTestManifestPayload(t, groupID, 4, hex.EncodeToString(sum3[:]), ManifestKindRecovery, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin, devMember})
	sigRecBad, _ := SignManifestPayload(pRecBad, "recovery", AlgEd25519, recPriv)
	if _, err := ValidateManifest(&SignedManifest{Payload: pRecBad, Signatures: []ManifestSignature{sigRecBad}}, sm3, m3); err == nil {
		t.Fatal("expected recovery manifest reusing old recovery_pub to be rejected")
	}
	// Valid recovery manifest with rotated recovery_pub passes ValidateManifest.
	pRecOK := buildTestManifestPayload(t, groupID, 4, hex.EncodeToString(sum3[:]), ManifestKindRecovery, hex.EncodeToString(recPub2), lockCfg, []ManifestDevice{devAdmin, devMember})
	sigRecOK, _ := SignManifestPayload(pRecOK, "recovery", AlgEd25519, recPriv)
	if _, err := ValidateManifest(&SignedManifest{Payload: pRecOK, Signatures: []ManifestSignature{sigRecOK}}, sm3, m3); err != nil {
		t.Fatalf("expected valid recovery manifest to pass: %v", err)
	}
	_ = m1
}

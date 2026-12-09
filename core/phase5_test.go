package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestActionsArgvInjectionAndTimeoutProcessTreeKill(t *testing.T) {
	m := &Manifest{
		V:     1,
		State: ManifestStateActive,
		Devices: []ManifestDevice{
			{ID: "target1", Role: "member"},
			{ID: "ctrl1", Role: "member"},
			{ID: "denied1", Role: "member"},
		},
		Permissions: []PermissionRule{
			{
				Target:       "target1",
				Source:       "ctrl1",
				Capabilities: []string{CapActionsRun},
			},
		},
	}

	var echoDef, sleepDef ActionDef
	if runtime.GOOS == "windows" {
		echoDef = ActionDef{
			ID:     "echo_safe",
			Argv:   []string{"cmd", "/c", "echo"},
			Params: []ActionParam{{Name: "msg", Pattern: `^[a-zA-Z0-9 _;'$()/\-\s]+$`}},
		}
		sleepDef = ActionDef{
			ID:         "slow",
			Argv:       []string{"powershell", "-NoProfile", "-Command", "Start-Process -NoNewWindow powershell -ArgumentList '-Command Start-Sleep -Seconds 30'; Start-Sleep -Seconds 30"},
			TimeoutSec: 1,
		}
	} else {
		echoDef = ActionDef{
			ID:     "echo_safe",
			Argv:   []string{"printf", "%s"},
			Params: []ActionParam{{Name: "msg", Pattern: `^.{1,64}$`}},
		}
		sleepDef = ActionDef{
			ID:         "slow",
			Argv:       []string{"sh", "-c", "sleep 30 & wait"},
			TimeoutSec: 1,
		}
	}
	strictDef := ActionDef{
		ID:     "strict_id",
		Argv:   []string{"cmd", "/c", "echo"},
		Params: []ActionParam{{Name: "id", Pattern: `^[a-z0-9_-]{1,16}$`}},
	}

	ar, err := NewActionRunner("target1", m, []ActionDef{echoDef, sleepDef, strictDef}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Denied controller cannot run actions.
	if _, err := ar.Run(context.Background(), "denied1", "echo_safe", map[string]string{"msg": "hi"}); err == nil {
		t.Fatal("expected denied1 to be rejected")
	}

	// 2. Injection parameter rejected by RE2 validation on strict_id.
	if _, err := ar.Run(context.Background(), "ctrl1", "strict_id", map[string]string{"id": "; rm -rf /"}); err == nil {
		t.Fatal("expected injection param to fail RE2 validation")
	}

	// 3. Literal text injection parameter is passed as argv, never executed as shell.
	res, err := ar.Run(context.Background(), "ctrl1", "echo_safe", map[string]string{"msg": "$(whoami)"})
	if err != nil {
		t.Fatalf("echo_safe failed: %v", err)
	}
	if !strings.Contains(res.Output, "$(whoami)") {
		t.Fatalf("expected literal $(whoami) output, got %q", res.Output)
	}

	// 4. Timeout kills process tree (grandchild included) promptly.
	start := time.Now()
	resTimeout, err := ar.Run(context.Background(), "ctrl1", "slow", nil)
	if err == nil || !resTimeout.TimedOut {
		t.Fatalf("expected timeout error, got err=%v timedOut=%v", err, resTimeout.TimedOut)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("process tree kill took too long: %v", time.Since(start))
	}
}

func TestShellGateAndUnprivilegedCheck(t *testing.T) {
	m := &Manifest{
		V:     1,
		State: ManifestStateActive,
		Devices: []ManifestDevice{
			{ID: "target1", Role: "member"},
			{ID: "ctrl1", Role: "member"},
			{ID: "noShell", Role: "member"},
		},
		Permissions: []PermissionRule{
			{Target: "target1", Source: "ctrl1", Capabilities: []string{CapShell}},
		},
	}

	al, err := NewAuditLogger(filepath.Join(t.TempDir(), "audit.log"), 0)
	if err != nil {
		t.Fatal(err)
	}

	// Local opt-in false -> even granted ctrl1 is denied.
	sgOff := NewShellGate("target1", m, false, al)
	if _, err := sgOff.AcquireSession("ctrl1"); err == nil {
		t.Fatal("expected shell to be denied when allow-shell=false")
	}

	// Local opt-in true -> noShell denied, ctrl1 allowed up to 3 sessions.
	sgOn := NewShellGate("target1", m, true, al)
	if _, err := sgOn.AcquireSession("noShell"); err == nil {
		t.Fatal("expected ungranted peer to be denied shell")
	}
	var releases []func()
	for range MaxShellSessions {
		rel, err := sgOn.AcquireSession("ctrl1")
		if err != nil {
			t.Fatalf("expected session acquire to succeed: %v", err)
		}
		releases = append(releases, rel)
	}
	if _, err := sgOn.AcquireSession("ctrl1"); err == nil {
		t.Fatal("expected 4th concurrent shell session to be rejected")
	}
	for _, rel := range releases {
		rel()
	}

	// Verify CheckUnprivileged runs cleanly in non-elevated test process.
	if err := CheckUnprivileged(false); err != nil {
		t.Logf("note: test process is elevated: %v", err)
	}
}

func TestLockDestroyAndRecoveryLifecycle(t *testing.T) {
	adminID, _ := GenerateIdentity(AlgEd25519)
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, recPriv, recPub, _ := GenerateEmergencyKey()
	_, _, recPub2, _ := GenerateEmergencyKey()

	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	lockPriv, lockPub, _ := DeriveLockKey("lock-test-passphrase-123", salt, DefaultArgon2Passes, MinArgon2MemoryKiB, 1)
	_, wrongLockPub, _ := DeriveLockKey("other-test-passphrase-456", salt, DefaultArgon2Passes, MinArgon2MemoryKiB, 1)
	_ = wrongLockPub

	gidBytes := make([]byte, 16)
	_, _ = rand.Read(gidBytes)
	groupID := hex.EncodeToString(gidBytes)

	otherGidBytes := make([]byte, 16)
	_, _ = rand.Read(otherGidBytes)
	otherGroupID := hex.EncodeToString(otherGidBytes)

	lockCfg := LockConfig{
		Pub: hex.EncodeToString(lockPub), SaltHex: hex.EncodeToString(salt),
		MemoryKiB: MinArgon2MemoryKiB, Passes: DefaultArgon2Passes, Lanes: 1,
	}
	devAdmin := ManifestDevice{
		ID: adminID.DeviceID, Name: "admin", IdentityPub: hex.EncodeToString(adminID.PubBytes),
		IdentityAlg: adminID.Alg, AdminPub: hex.EncodeToString(admPub), AdminAlg: AlgEd25519,
		Role: "admin", Platform: "windows",
	}
	p1 := buildTestManifestPayload(t, groupID, 1, "", ManifestKindNormal, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin})
	sig1, _ := SignManifestPayload(p1, adminID.DeviceID, AlgEd25519, admPriv)
	sm1 := &SignedManifest{Payload: p1, Signatures: []ManifestSignature{sig1}}

	tmp := t.TempDir()
	manifestPath := filepath.Join(tmp, "manifest.json")
	store := NewManifestStore(manifestPath)
	_, m1, err := store.AcceptChain([]*SignedManifest{sm1})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Recovery staging, delay check, and admin cancellation at same version.
	sum1 := sha256.Sum256(p1)
	pRec := buildTestManifestPayload(t, groupID, 2, hex.EncodeToString(sum1[:]), ManifestKindRecovery, hex.EncodeToString(recPub2), lockCfg, []ManifestDevice{devAdmin})
	sigRec, _ := SignManifestPayload(pRec, "recovery", AlgEd25519, recPriv)
	smRec := &SignedManifest{Payload: pRec, Signatures: []ManifestSignature{sigRec}}

	var rm RecoveryManager
	if err := rm.Stage(smRec, sm1, m1); err != nil {
		t.Fatalf("Stage recovery: %v", err)
	}
	if rm.Ready(time.Now().UTC()) {
		t.Fatal("recovery must not be ready before effective_at")
	}
	if !rm.Ready(time.Now().UTC().Add(2 * time.Hour)) {
		t.Fatal("recovery should be ready after effective_at")
	}

	// Admin cancels by publishing normal manifest at v2.
	p2Admin := buildTestManifestPayload(t, groupID, 2, hex.EncodeToString(sum1[:]), ManifestKindNormal, hex.EncodeToString(recPub), lockCfg, []ManifestDevice{devAdmin})
	sig2Admin, _ := SignManifestPayload(p2Admin, adminID.DeviceID, AlgEd25519, admPriv)
	sm2Admin := &SignedManifest{Payload: p2Admin, Signatures: []ManifestSignature{sig2Admin}}
	if _, err := rm.CancelIfAdminBeats(sm2Admin, sm1, m1); err != nil {
		t.Fatalf("CancelIfAdminBeats: %v", err)
	}
	if rm.PendingSM != nil {
		t.Fatal("expected pending recovery to be discarded after admin manifest")
	}

	// 2. Lock (Destroy): wrong key & wrong group_id rejected; valid Destroy wipes & records tombstone.
	wrongDM, _ := BuildDestroyMessage(groupID, admPriv)
	ts := NewTombstoneStore(filepath.Join(tmp, "tombstones.json"))
	if err := ts.AcceptDestroy(m1, wrongDM, manifestPath); err == nil {
		t.Fatal("expected Destroy signed with wrong key to be rejected")
	}
	replayDM, _ := BuildDestroyMessage(otherGroupID, lockPriv)
	if err := ts.AcceptDestroy(m1, replayDM, manifestPath); err == nil {
		t.Fatal("expected Destroy for another group_id to be rejected")
	}

	validDM, err := BuildDestroyMessage(groupID, lockPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.AcceptDestroy(m1, validDM, manifestPath); err != nil {
		t.Fatalf("AcceptDestroy failed: %v", err)
	}
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Fatal("expected manifest file to be wiped on Destroy")
	}
	destroyed, err := ts.IsDestroyed(groupID)
	if err != nil || !destroyed {
		t.Fatalf("expected groupID tombstone to be recorded: (%v, %v)", destroyed, err)
	}
}

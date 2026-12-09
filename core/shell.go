package core

import (
	"errors"
	"sync"
	"time"
)

const (
	ShellIdleTimeout  = 15 * time.Minute
	ShellHardLimit    = 8 * time.Hour
	MaxShellSessions  = 3
)

// ShellGate enforces Sec. 6.7: both manifest CapShell grant AND local allow-shell=true opt-in,
// plus max 3 concurrent sessions per target and audit logging.
type ShellGate struct {
	mu         sync.Mutex
	selfID     string
	manifest   *Manifest
	allowShell bool
	active     int
	audit      *AuditLogger
}

// NewShellGate creates a ShellGate with allowShell defaulting to false.
func NewShellGate(selfID string, m *Manifest, allowShell bool, audit *AuditLogger) *ShellGate {
	return &ShellGate{
		selfID:     selfID,
		manifest:   m,
		allowShell: allowShell,
		audit:      audit,
	}
}

// UpdateManifest updates the manifest used for shell authorization.
func (sg *ShellGate) UpdateManifest(m *Manifest) {
	sg.mu.Lock()
	sg.manifest = m
	sg.mu.Unlock()
}

// AcquireSession checks manifest grant, local opt-in, and session limit (max 3).
// On success it returns a release function that logs session end.
func (sg *ShellGate) AcquireSession(requesterID string) (func(), error) {
	sg.mu.Lock()
	defer sg.mu.Unlock()

	if !sg.allowShell || !Authorize(sg.manifest, requesterID, sg.selfID, CapShell, "") {
		if sg.audit != nil {
			_ = sg.audit.Log(requesterID, CapShell, "pty", "denied")
		}
		return nil, errors.New(genericDeniedErr)
	}
	if sg.active >= MaxShellSessions {
		if sg.audit != nil {
			_ = sg.audit.Log(requesterID, CapShell, "pty", "denied_max_sessions")
		}
		return nil, errors.New("too many shell sessions")
	}
	sg.active++
	if sg.audit != nil {
		_ = sg.audit.Log(requesterID, CapShell, "pty", "session_start")
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			sg.mu.Lock()
			if sg.active > 0 {
				sg.active--
			}
			sg.mu.Unlock()
			if sg.audit != nil {
				_ = sg.audit.Log(requesterID, CapShell, "pty", "session_end")
			}
		})
	}, nil
}

// CheckUnprivileged enforces S9: refuse running as root (Linux) or elevated Admin (Windows)
// unless allowPrivileged is explicitly set.
func CheckUnprivileged(allowPrivileged bool) error {
	if !isElevatedProcess() {
		return nil
	}
	if !allowPrivileged {
		return errors.New("S9: refusing to run as root/administrator without explicit override flag")
	}
	return nil
}

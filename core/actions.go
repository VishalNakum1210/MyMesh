package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sync"
	"time"
)

const (
	DefaultActionTimeout = 60 * time.Second
	MaxActionOutputBytes = 64 << 10 // 64 KiB combined stdout + stderr (Sec. 6.6)
)

// ActionParam defines one named parameter validated by a Go RE2 regex.
type ActionParam struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

// ActionDef defines one locally approved action (never a shell string, S8).
type ActionDef struct {
	ID         string        `json:"id"`
	Argv       []string      `json:"argv"`
	Params     []ActionParam `json:"params,omitempty"`
	TimeoutSec int           `json:"timeout_sec,omitempty"`
}

// ActionResult holds the exit code and capped combined output.
type ActionResult struct {
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
}

// ActionRunner executes pre-approved local actions with RE2 validation and manifest auth.
type ActionRunner struct {
	selfID   string
	manifest *Manifest
	actions  map[string]ActionDef
	audit    *AuditLogger
	mu       sync.RWMutex
}

// NewActionRunner builds an ActionRunner from local ActionDefs.
func NewActionRunner(selfID string, m *Manifest, defs []ActionDef, audit *AuditLogger) (*ActionRunner, error) {
	amap := make(map[string]ActionDef, len(defs))
	for _, d := range defs {
		if d.ID == "" || len(d.Argv) == 0 {
			return nil, fmt.Errorf("invalid action def %q", d.ID)
		}
		for _, p := range d.Params {
			if _, err := regexp.Compile(p.Pattern); err != nil {
				return nil, fmt.Errorf("invalid RE2 pattern for %s.%s: %w", d.ID, p.Name, err)
			}
		}
		amap[d.ID] = d
	}
	return &ActionRunner{
		selfID:   selfID,
		manifest: m,
		actions:  amap,
		audit:    audit,
	}, nil
}

// UpdateManifest atomically updates the manifest used for actions.run authorization.
func (ar *ActionRunner) UpdateManifest(m *Manifest) {
	ar.mu.Lock()
	ar.manifest = m
	ar.mu.Unlock()
}

// Run executes actionID with params if authorized by the manifest (S4, S8).
func (ar *ActionRunner) Run(ctx context.Context, requesterID, actionID string, params map[string]string) (*ActionResult, error) {
	ar.mu.RLock()
	m := ar.manifest
	def, ok := ar.actions[actionID]
	ar.mu.RUnlock()

	if !Authorize(m, requesterID, ar.selfID, CapActionsRun, "") {
		if ar.audit != nil {
			_ = ar.audit.Log(requesterID, CapActionsRun, actionID, "denied")
		}
		return nil, errors.New(genericDeniedErr)
	}
	if !ok {
		if ar.audit != nil {
			_ = ar.audit.Log(requesterID, CapActionsRun, actionID, "unknown_action")
		}
		return nil, errors.New("unknown action")
	}

	argv := make([]string, len(def.Argv))
	copy(argv, def.Argv)
	for _, p := range def.Params {
		val, exists := params[p.Name]
		if !exists {
			return nil, fmt.Errorf("missing parameter %q", p.Name)
		}
		re := regexp.MustCompile(p.Pattern)
		if !re.MatchString(val) {
			if ar.audit != nil {
				_ = ar.audit.Log(requesterID, CapActionsRun, actionID, "denied_param")
			}
			return nil, fmt.Errorf("parameter %q failed validation", p.Name)
		}
		argv = append(argv, val)
	}

	timeout := DefaultActionTimeout
	if def.TimeoutSec > 0 {
		timeout = time.Duration(def.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(argv[0], argv[1:]...)
	var outBuf limitedBuffer
	outBuf.max = MaxActionOutputBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	res, err := runCmdWithProcessTreeKill(runCtx, cmd, &outBuf)
	if ar.audit != nil {
		status := "ok"
		if err != nil {
			status = "error"
		}
		_ = ar.audit.Log(requesterID, CapActionsRun, actionID, status)
	}
	return res, err
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (lb *limitedBuffer) Write(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	rem := lb.max - lb.buf.Len()
	if rem <= 0 {
		lb.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = lb.buf.Write(p[:rem])
		lb.truncated = true
		return len(p), nil
	}
	_, _ = lb.buf.Write(p)
	return len(p), nil
}

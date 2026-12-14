package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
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

// DefaultActionDefs returns built-in safe read-only system status actions for the host OS
// when no custom actions.json file is configured.
func DefaultActionDefs() []ActionDef {
	if runtime.GOOS == "windows" {
		return []ActionDef{
			{ID: "disk", Argv: []string{"powershell", "-NoProfile", "-Command", "Get-PSDrive -PSProvider FileSystem | Format-Table Name,@{n='Used(GB)';e={[math]::Round($_.Used/1GB,2)}},@{n='Free(GB)';e={[math]::Round($_.Free/1GB,2)}} -AutoSize"}},
			{ID: "uptime", Argv: []string{"powershell", "-NoProfile", "-Command", "$u=(Get-Date)-(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; \"up {0}d {1}h {2}m\" -f $u.Days,$u.Hours,$u.Minutes"}},
			{ID: "memory", Argv: []string{"powershell", "-NoProfile", "-Command", "$os=Get-CimInstance Win32_OperatingSystem; $tot=[math]::Round($os.TotalVisibleMemorySize/1MB,2); $free=[math]::Round($os.FreePhysicalMemory/1MB,2); \"Total: {0} GB | Free: {1} GB | Used: {2} GB\" -f $tot,$free,[math]::Round($tot-$free,2)"}},
			{ID: "status", Argv: []string{"powershell", "-NoProfile", "-Command", "\"OS: \" + [System.Environment]::OSVersion.VersionString + \" | Host: \" + $env:COMPUTERNAME"}},
			{ID: "ip", Argv: []string{"ipconfig"}},
		}
	}
	return []ActionDef{
		{ID: "disk", Argv: []string{"df", "-h"}},
		{ID: "uptime", Argv: []string{"uptime"}},
		{ID: "memory", Argv: []string{"free", "-m"}},
		{ID: "status", Argv: []string{"uname", "-a"}},
		{ID: "ip", Argv: []string{"ip", "-brief", "addr"}},
	}
}

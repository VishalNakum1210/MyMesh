//go:build windows

package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const createNoWindowFlag = 0x08000000

// StartAgentBackground launches meshagent.exe silently in the background if found next to the executable.
func StartAgentBackground(dataDir, hubAddr string) {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	agentBin := filepath.Join(filepath.Dir(exePath), "meshagent.exe")
	if _, err := os.Stat(agentBin); err != nil {
		return
	}
	args := []string{"run", "--listen", ":9443", "--data", dataDir}
	if hubAddr != "" {
		args = append(args, "--hub", hubAddr)
	}
	cmd := exec.Command(agentBin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindowFlag,
	}
	_ = cmd.Start()
}

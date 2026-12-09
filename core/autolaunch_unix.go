//go:build !windows

package core

import (
	"os"
	"os/exec"
	"path/filepath"
)

// StartAgentBackground starts meshagent via systemd --user or directly in the background.
func StartAgentBackground(dataDir, hubAddr string) {
	if exec.Command("systemctl", "--user", "enable", "--now", "meshagent.service").Run() == nil {
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	agentBin := filepath.Join(filepath.Dir(exePath), "meshagent")
	if _, err := os.Stat(agentBin); err != nil {
		agentBin = "meshagent"
	}
	args := []string{"run", "--listen", ":9443", "--data", dataDir}
	if hubAddr != "" {
		args = append(args, "--hub", hubAddr)
	}
	_ = exec.Command(agentBin, args...).Start()
}

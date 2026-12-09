package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"mymesh/core"
)

func main() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	binDir := filepath.Dir(exePath)
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".mymesh")
	_ = os.MkdirAll(dataDir, 0o700)

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	hubBin := filepath.Join(binDir, "meshhub"+ext)
	agentBin := filepath.Join(binDir, "meshagent"+ext)
	ctlBin := filepath.Join(binDir, "meshctl"+ext)

	// 1. Start local hub silently if port 8443 is not already listening.
	if !tcpOpen("127.0.0.1:8443") {
		if _, err := os.Stat(hubBin); err == nil {
			_ = startDetached(hubBin, "--listen", ":8443", "--data", filepath.Join(dataDir, "hubdata"))
			for range 30 {
				if _, err := os.Stat(filepath.Join(dataDir, "hubdata", "hub.key")); err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}

	// 2. If already enrolled, start meshagent silently in the background.
	if _, err := os.Stat(filepath.Join(dataDir, "manifest.json")); err == nil {
		if _, err := os.Stat(agentBin); err == nil {
			docsDir := filepath.Join(home, "Documents")
			args := []string{"run", "--listen", ":9443", "--data", dataDir, "--hub", core.DetectAdvertiseIP() + ":8443"}
			if fi, err := os.Stat(docsDir); err == nil && fi.IsDir() {
				args = append(args, "--roots", "docs="+docsDir)
			}
			_ = startDetached(agentBin, args...)
		}
	}

	// 3. Launch the Desktop GUI window.
	_ = runForeground(ctlBin, "ui", "--data", dataDir)
}

func tcpOpen(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

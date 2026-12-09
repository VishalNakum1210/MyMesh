package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func cmdInstallService(args []string) error {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	hubAddr := fs.String("hub", "", "hub host:port")
	listenAddr := fs.String("listen", ":9443", "QUIC listen address")
	roots := fs.String("roots", "", "root aliases (e.g. docs=/path)")
	dataDir := fs.String("data", defaultDataDir(), "config/state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)

	cmdArgs := []string{"run", "--listen", *listenAddr, "--data", *dataDir}
	if *hubAddr != "" {
		cmdArgs = append(cmdArgs, "--hub", *hubAddr)
	}
	if *roots != "" {
		cmdArgs = append(cmdArgs, "--roots", *roots)
	}

	if runtime.GOOS == "windows" {
		startupDir := filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
		if err := os.MkdirAll(startupDir, 0o755); err != nil {
			return err
		}
		batPath := filepath.Join(startupDir, "meshagent.vbs")
		argStr := strings.Join(cmdArgs, " ")
		// Run hidden in background on login without popping a console window.
		vbs := fmt.Sprintf("Set WshShell = CreateObject(\"WScript.Shell\")\r\nWshShell.Run \"\"\"%s\"\" %s\", 0, False\r\n", exe, argStr)
		if err := os.WriteFile(batPath, []byte(vbs), 0o644); err != nil {
			return err
		}
		fmt.Printf("installed Windows startup launcher: %s\n", batPath)
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return err
	}
	unitPath := filepath.Join(unitDir, "meshagent.service")
	unit := fmt.Sprintf(`[Unit]
Description=MyMesh Encrypted Device Agent
After=network-online.target

[Service]
ExecStart=%s %s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, exe, strings.Join(cmdArgs, " "))
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	_ = exec.Command("systemctl", "--user", "enable", "--now", "meshagent.service").Run()
	fmt.Printf("installed systemd user service: %s\n", unitPath)
	return nil
}

func cmdUninstallService() error {
	if runtime.GOOS == "windows" {
		batPath := filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "meshagent.vbs")
		if err := os.Remove(batPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Println("removed Windows startup launcher")
		return nil
	}
	_ = exec.Command("systemctl", "--user", "disable", "--now", "meshagent.service").Run()
	home, _ := os.UserHomeDir()
	unitPath := filepath.Join(home, ".config", "systemd", "user", "meshagent.service")
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("removed systemd user service")
	return nil
}

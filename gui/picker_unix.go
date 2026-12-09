//go:build !windows

package gui

import (
	"errors"
	"os/exec"
	"strings"
)

func pickLocalFile() (string, error) {
	if p, err := exec.LookPath("zenity"); err == nil {
		out, err := exec.Command(p, "--file-selection", "--title=Select file to upload").Output()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	if p, err := exec.LookPath("kdialog"); err == nil {
		out, err := exec.Command(p, "--getopenfilename").Output()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	return "", errors.New("no file picker found (install zenity or kdialog)")
}

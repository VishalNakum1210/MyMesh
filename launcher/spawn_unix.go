//go:build !windows

package main

import "os/exec"

func startDetached(bin string, args ...string) error {
	return exec.Command(bin, args...).Start()
}

func runForeground(bin string, args ...string) error {
	return exec.Command(bin, args...).Run()
}

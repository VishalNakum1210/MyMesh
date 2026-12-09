//go:build linux

package core

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
)

func runCmdWithProcessTreeKill(ctx context.Context, cmd *exec.Cmd, out *limitedBuffer) (*ActionResult, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timedOut := false
	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		timedOut = true
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		waitErr = <-done
	}

	out.mu.Lock()
	res := &ActionResult{
		ExitCode:  0,
		Output:    out.buf.String(),
		Truncated: out.truncated,
		TimedOut:  timedOut,
	}
	out.mu.Unlock()

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	if timedOut {
		return res, ctx.Err()
	}
	return res, nil
}

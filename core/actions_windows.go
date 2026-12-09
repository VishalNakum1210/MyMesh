//go:build windows

package core

import (
	"context"
	"errors"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

func runCmdWithProcessTreeKill(ctx context.Context, cmd *exec.Cmd, out *limitedBuffer) (*ActionResult, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(job)

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	procHandle, err := windows.OpenProcess(windows.PROCESS_ALL_ACCESS, false, uint32(cmd.Process.Pid))
	if err == nil {
		_ = windows.AssignProcessToJobObject(job, procHandle)
		_ = windows.CloseHandle(procHandle)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timedOut := false
	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		timedOut = true
		_ = windows.TerminateJobObject(job, 1)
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

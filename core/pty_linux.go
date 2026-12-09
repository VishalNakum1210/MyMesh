//go:build linux

package core

import (
	"context"
	"io"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// HandleShellStream serves an interactive PTY shell over StreamShell (0x03) on Linux.
func HandleShellStream(ctx context.Context, conn Conn, s Stream, sg *ShellGate) {
	defer s.Close()
	release, err := sg.AcquireSession(conn.PeerDeviceID())
	if err != nil {
		_ = WriteFrame(s, []byte(genericDeniedErr), MaxControlFrameBytes)
		return
	}
	defer release()

	shellBin := "/bin/sh"
	cmd := exec.Command(shellBin)
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		_ = WriteFrame(s, []byte("shell start failed"), MaxControlFrameBytes)
		return
	}
	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}()

	_ = WriteFrame(s, []byte("OK"), MaxControlFrameBytes)

	sessCtx, cancel := context.WithTimeout(ctx, ShellHardLimit)
	defer cancel()

	// Pump PTY -> QUIC stream.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if werr := WriteFrame(s, buf[:n], MaxControlFrameBytes); werr != nil {
					cancel()
					return
				}
			}
			if err != nil {
				cancel()
				return
			}
		}
	}()

	// Pump QUIC stream -> PTY with idle timeout.
	for {
		select {
		case <-sessCtx.Done():
			return
		default:
		}
		_ = s.SetDeadline(time.Now().Add(ShellIdleTimeout))
		data, err := ReadFrame(s, MaxControlFrameBytes)
		if err != nil {
			if err == io.EOF {
				return
			}
			return
		}
		if len(data) == 0 {
			continue
		}
		if _, err := ptmx.Write(data); err != nil {
			return
		}
	}
}

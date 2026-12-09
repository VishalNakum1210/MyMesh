//go:build windows

package core

import "context"

// HandleShellStream denies interactive shell on Windows in v1 (Sec. 6.7 / D8).
func HandleShellStream(_ context.Context, conn Conn, s Stream, sg *ShellGate) {
	defer s.Close()
	if sg != nil && sg.audit != nil {
		_ = sg.audit.Log(conn.PeerDeviceID(), CapShell, "pty", "denied_windows_v1")
	}
	_ = WriteFrame(s, []byte("shell not supported on Windows in v1"), MaxControlFrameBytes)
}

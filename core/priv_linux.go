//go:build linux

package core

import "os"

func isElevatedProcess() bool {
	return os.Geteuid() == 0
}

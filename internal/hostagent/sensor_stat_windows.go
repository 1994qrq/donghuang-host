//go:build windows

package hostagent

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

func sensorFileIdentity(info os.FileInfo) string {
	st, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s:%d:%d", info.Name(), st.CreationTime.HighDateTime, st.CreationTime.LowDateTime)
}
func sensorRootOwned(os.FileInfo) bool                { return false }
func sensorFileOwner(os.FileInfo) (string, time.Time) { return "", time.Time{} }

//go:build linux

package hostagent

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
)

func sensorFileIdentity(info os.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}
func sensorRootOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0022 == 0
}

// sensorFileOwner reports who owns a file and when its inode last changed;
// unlike the modification time, the change time cannot be set back by touch.
func sensorFileOwner(info os.FileInfo) (uid string, changed time.Time) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", time.Time{}
	}
	return strconv.FormatUint(uint64(st.Uid), 10), time.Unix(st.Ctim.Sec, st.Ctim.Nsec).UTC()
}

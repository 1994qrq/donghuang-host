//go:build !linux && !windows

package hostagent

import (
	"os"
	"time"
)

func sensorFileIdentity(info os.FileInfo) string      { return info.Name() + info.ModTime().String() }
func sensorRootOwned(os.FileInfo) bool                { return false }
func sensorFileOwner(os.FileInfo) (string, time.Time) { return "", time.Time{} }

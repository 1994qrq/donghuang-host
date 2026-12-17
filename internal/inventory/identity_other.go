//go:build !linux

package inventory

import "os"

func runtimeIdentity(info os.FileInfo) string    { return "" }
func runtimeChangedUnix(info os.FileInfo) int64  { return 0 }
func runtimeLocalTimestampFS(file *os.File) bool { return false }
func processGone(err error) bool                 { return os.IsNotExist(err) }

func fileObjectIdentity(info os.FileInfo) string                       { return "" }
func matchesMapping(info os.FileInfo, major, minor, inode uint64) bool { return false }

//go:build !linux

package hostagent

import "os"

func quickEligibleInfo(info os.FileInfo) bool { return info.Mode().IsRegular() }

// Production host authorization runs on Linux. Other hosts support fixtures.
func quickOpenRead(root *os.Root, name string) (*os.File, error) { return root.Open(name) }

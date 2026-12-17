//go:build !linux

package vuln

import "os"

func recoverSnapshotStage(string) error { return nil }
func newSnapshotStage(dir string) (*os.File, func(), error) {
	f, err := os.CreateTemp(dir, "state-*")
	return f, func() {}, err
}

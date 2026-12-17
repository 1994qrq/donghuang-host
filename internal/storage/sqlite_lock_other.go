//go:build !linux && !windows

package storage

import (
	"errors"
	"os"
)

func lockDatabaseOwner(string) (*os.File, error) {
	return nil, errors.New("当前平台尚无经过验证的证据库所有者锁")
}

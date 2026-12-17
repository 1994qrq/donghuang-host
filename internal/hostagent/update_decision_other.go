//go:build !linux

package hostagent

import "errors"

func lockUpdateDecision(string) (func(), error) {
	return nil, errors.New("升级助手仅适用于 Linux")
}

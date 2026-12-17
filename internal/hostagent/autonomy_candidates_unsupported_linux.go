//go:build linux && !amd64 && !arm64

package hostagent

import (
	"errors"
	"os"
)

func quickEligibleInfo(info os.FileInfo) bool { return false }
func quickOpenRead(root *os.Root, name string) (*os.File, error) {
	return nil, errors.New("此架构尚未验证快捷文件读取，不能提供快捷授权")
}

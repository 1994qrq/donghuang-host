//go:build !linux

package hostagent

import "os"

// Non-Linux is limited to isolated fixtures. Real monitoring rejects it in main.
const behaviorReadFlags = os.O_RDONLY

//go:build !linux

package inventory

import "os"

const inventoryReadFlags = os.O_RDONLY

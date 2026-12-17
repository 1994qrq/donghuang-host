//go:build linux

package inventory

import (
	"os"
	"syscall"
)

// A service-controlled dependency file must not hang the sensor via a FIFO.
const inventoryReadFlags = os.O_RDONLY | syscall.O_NONBLOCK

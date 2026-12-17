package hostagent

import "time"

type hostSaveProof struct {
	Path string
	At   time.Time
}

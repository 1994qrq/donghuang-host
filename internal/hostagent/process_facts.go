package hostagent

import "time"

type ProcessFacts struct {
	BootID     string    `json:"boot_id,omitempty"`
	StartTicks string    `json:"start_ticks,omitempty"`
	Unit       string    `json:"unit,omitempty"`
	DiskState  string    `json:"disk_state"`
	ObservedAt time.Time `json:"observed_at"`
}

func processPreviouslyRecorded(events []Event, p processObservation) bool {
	if p.Facts == nil || p.Facts.BootID == "" || p.Facts.StartTicks == "" {
		return false
	}
	for _, e := range events {
		if e.Kind == "suspicious_process" && e.PID == p.PID && e.Path == p.Exe && e.Process != nil && e.Process.BootID == p.Facts.BootID && e.Process.StartTicks == p.Facts.StartTicks {
			return true
		}
	}
	return false
}

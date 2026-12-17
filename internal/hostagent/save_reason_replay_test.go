package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

type replayDropCounters struct{ packets int }

func (r *replayDropCounters) Run(_ context.Context, args []string, _ string) ([]byte, error) {
	if args[len(args)-1] != "blocked_v4" {
		return []byte(`{"nftables":[]}`), nil
	}
	r.packets += 10
	return []byte(fmt.Sprintf(`{"nftables":[{"set":{"elem":[{"elem":{"val":"203.0.113.10","counter":{"packets":%d}}}]}}]}`, r.packets)), nil
}

// Opt-in, paced minute of harmless fixture records; the only kernel interface is a counter stub.
func TestMinutePersistenceAttribution(t *testing.T) {
	if os.Getenv("DH_RC_WRITE_REPLAY") != "1" {
		t.Skip("isolated minute replay")
	}
	a, root, logfile, _ := checkpointWebAgent(t)
	ctx := context.Background()
	start := time.Now().UTC()
	a.state.Blocks = map[string]time.Time{"203.0.113.10": start.Add(time.Hour)}
	a.firewall = &Firewall{Config: a.config, Runner: &replayDropCounters{}}
	a.localProbes = true
	a.inventory.Assets[0].Address = "127.0.0.1"
	for i := 0; i < 9400; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint("seed", i), Kind: "audit_exec", Time: start, Summary: strings.Repeat("x", 580)})
	}
	if err := a.commitEvidence(a.state, start); err != nil {
		t.Fatal(err)
	}
	w, b := a.persistence.saveReasons()
	for sec := 1; sec <= 60; sec++ {
		at := start.Add(time.Duration(sec) * time.Second)
		time.Sleep(time.Until(at))
		if sec%4 == 0 {
			msg := fmt.Sprintf("Failed password for invalid user fixture from 203.0.113.%d port 5555 ssh2", 30+sec%8)
			if err := a.Process(ctx, journalLine(sec, at, msg, nil), at); err != nil {
				t.Fatal(err)
			}
		}
		if sec%3 == 0 {
			if err := a.Process(ctx, journalLine(sec+100, at, "DH-PROBE IN=eth0 OUT= SRC=192.0.2.7 DST=192.0.2.1 PROTO=TCP SPT=2222 DPT=3389 SYN", map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
				t.Fatal(err)
			}
		}
		if sec%12 == 0 {
			appendCheckpointLog(t, logfile, checkpointAccess(at, "/.env", 404))
			a.readWebLogsAt(ctx, root, at)
			// Expired synthetic review inputs exercise the real queue/drain/commit path, with no network request.
			for n := 0; n < 4; n++ {
				a.queueExposureCheck(exposureCheck{AssetID: "web", Port: 8080, Source: "192.0.2.9", Path: fmt.Sprintf("/fixture-%d-%d", sec, n), Seen: at.Add(-6 * time.Minute)})
			}
			a.drainExposureChecks(ctx)
		}
		if sec%30 == 0 {
			a.refreshBlockEffects(ctx, at)
		}
		if err := a.FlushCursor(at, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.FlushCursor(start.Add(time.Minute), true); err != nil {
		t.Fatal(err)
	}
	w2, b2 := a.persistence.saveReasons()
	diff := map[string][2]uint64{}
	for k, v := range w2 {
		if v > w[k] {
			diff[k] = [2]uint64{v - w[k], b2[k] - b[k]}
		}
	}
	report, _ := json.Marshal(diff)
	t.Logf("elapsed=%.2fs reasons=%s", time.Since(start).Seconds(), report)
	gaps := 0
	for _, ev := range a.state.Events {
		if ev.Kind == "exposure_unverified" {
			gaps++
		}
	}
	if gaps != 20 || a.state.BlockEffects["203.0.113.10"].Packets != 20 {
		t.Fatalf("missing retained observations gaps=%d drops=%+v", gaps, a.state.BlockEffects)
	}
}

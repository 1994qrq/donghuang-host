package inventory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

func TestRuntimeRandomAccessReadsSpendTheSharedBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probe := &runtimeProbeContext{ctx: ctx, remaining: 3}
	r := &runtimeCountedReaderAt{probe: probe, r: bytes.NewReader([]byte("abcd"))}
	if n, err := r.ReadAt(make([]byte, 2), 1); n != 2 || err != nil || probe.remaining != 1 {
		t.Fatal(n, err, probe.remaining)
	}
	if n, err := r.ReadAt(make([]byte, 2), 0); n != 0 || !errors.Is(err, errSourceRuntimeBudget) || probe.remaining != 1 {
		t.Fatal(n, err, probe.remaining)
	}
	if n, err := r.ReadAt(make([]byte, 1), 9); n != 0 || !errors.Is(err, io.EOF) || probe.remaining != 1 {
		t.Fatal(n, err, probe.remaining)
	}
	cancel()
	if n, err := r.ReadAt(make([]byte, 1), 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
}

func TestRuntimeGenerationProofBindsEveryCodeObjectAndCoreHash(t *testing.T) {
	for _, mode := range []string{"complete", "no_core", "wrong_core_hash", "wrong_object_hash", "equal_tick", "other_boot", "unbound", "duplicate_core", "missing_launcher"} {
		t.Run(mode, func(t *testing.T) {
			b := RuntimeBuild{FileIdentity: "core-id", SHA256: "core-sha", CodeObjects: []RuntimeCodeObject{{Role: "launcher", FileIdentity: "launcher-id", SHA256: "launcher-sha", HostBound: true}, {Role: "core", FileIdentity: "core-id", SHA256: "core-sha", HostBound: true}}}
			p := RuntimeInstance{BootID: "boot", StartTicks: "100", GenerationEvidence: []RuntimeGenerationEvidence{{FileIdentity: "launcher-id", SHA256: "launcher-sha", BootID: "boot", TickHz: 100, ObservedUpperTick: 50, ProcessStartTicks: "100", EvidenceID: "one"}, {FileIdentity: "core-id", SHA256: "core-sha", BootID: "boot", TickHz: 100, ObservedUpperTick: 60, ProcessStartTicks: "100", EvidenceID: "two"}}}
			switch mode {
			case "no_core":
				b.CodeObjects = nil
			case "wrong_core_hash":
				b.SHA256 = "other"
			case "wrong_object_hash":
				p.GenerationEvidence[1].SHA256 = "other"
			case "equal_tick":
				p.GenerationEvidence[1].ObservedUpperTick = 100
			case "other_boot":
				p.GenerationEvidence[1].BootID = "other"
			case "unbound":
				b.CodeObjects[1].HostBound = false
			case "duplicate_core":
				b.CodeObjects[0].Role = "core"
			case "missing_launcher":
				p.GenerationEvidence = p.GenerationEvidence[1:]
			}
			if RuntimeGenerationComplete(b, p) != (mode == "complete") {
				t.Fatal(mode, b, p)
			}
		})
	}
}

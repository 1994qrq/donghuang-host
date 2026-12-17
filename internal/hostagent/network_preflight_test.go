package hostagent

import (
	"context"
	"errors"
	"testing"
	"time"
)

type oneInterruptedPreflight struct {
	fakeRunner
	checks int
	first  error
}

type startupBudgetProbe struct {
	fakeRunner
	start    time.Time
	limit    time.Duration
	deadline time.Time
}

func (r *startupBudgetProbe) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	r.limit = nftTimeout(ctx)
	r.deadline, _ = ctx.Deadline()
	return r.fakeRunner.Run(ctx, args, input)
}

func TestColdNetworkBudgetDoesNotLeakToOrdinaryOperations(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	r := &startupBudgetProbe{start: time.Now()}
	if err := a.InitNetwork(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if r.limit <= 5*time.Second || r.deadline.IsZero() || r.deadline.Sub(r.start) > 61*time.Second {
		t.Fatal("missing bounded startup budget")
	}
	if _, err := a.firewall.Prepare(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if r.limit != 5*time.Second {
		t.Fatal("runtime firewall inherited slow startup timeout")
	}
}

func (r *oneInterruptedPreflight) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	if len(args) > 0 && args[0] == "--check" {
		r.checks++
		if r.checks == 1 {
			return nil, r.first
		}
	}
	return r.fakeRunner.Run(ctx, args, input)
}

func TestNetworkTransientPreflightNeverReducesCoverage(t *testing.T) {
	for _, failure := range []error{context.Canceled, context.DeadlineExceeded, errors.New("signal: killed"), errors.New("permission denied"), errors.New("out of memory")} {
		t.Run(failure.Error(), func(t *testing.T) {
			defer func() { plainBlockSets.Store(false); noEgressWatch.Store(false) }()
			runner := &oneInterruptedPreflight{first: failure}
			fw := &Firewall{Config: DefaultConfig(), Runner: runner}
			batch, err := fw.Prepare(context.Background(), nil)
			if !errors.Is(err, failure) || batch != "" || runner.checks != 1 || plainBlockSets.Load() || noEgressWatch.Load() {
				t.Fatalf("inconclusive check became a capability decision: checks=%d error=%v", runner.checks, err)
			}
		})
	}
}

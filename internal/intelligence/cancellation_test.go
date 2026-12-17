package intelligence

import (
	"context"
	"errors"
	"testing"
)

func TestCallerCancellationDoesNotTripProviderBreaker(t *testing.T) {
	meter := NewMeter()
	p := Provider{Profile: "cancel-test", Model: "fixture", Meter: meter}
	for range 5 {
		ctx, cancel := context.WithCancel(context.Background())
		_, err := failover(ctx, p, func(Provider) (tokenUsage, error) {
			cancel()
			return tokenUsage{}, errors.New("provider request canceled")
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	if !meter.Available(p.Profile) {
		t.Fatal("operator cancellation tripped model breaker")
	}
	_, calls, _ := meter.Snapshot()
	if len(calls) != 5 {
		t.Fatal(calls)
	}
	for _, c := range calls {
		if c.Kind != "cancelled" {
			t.Fatal(c)
		}
	}
}

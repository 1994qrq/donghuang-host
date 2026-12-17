package intelligence

import "context"

type requestCounterKey struct{}
type requestGateKey struct{}

// The gate reserves a durable allowance before every HTTP attempt, including
// compatibility retries and fallback providers. A denied attempt sends nothing.
func WithRequestGate(ctx context.Context, gate func() error) context.Context {
	return context.WithValue(ctx, requestGateKey{}, gate)
}

func reserveRequest(ctx context.Context) error {
	if gate, ok := ctx.Value(requestGateKey{}).(func() error); ok && gate != nil { return gate() }
	return nil
}

// WithRequestCounter observes provider HTTP attempts, including retry/fallback
// and tool rounds, without storing payloads or changing configured providers.
func WithRequestCounter(ctx context.Context, count func()) context.Context {
	return context.WithValue(ctx, requestCounterKey{}, count)
}

func countRequest(ctx context.Context) {
	if count, ok := ctx.Value(requestCounterKey{}).(func()); ok && count != nil {
		count()
	}
}

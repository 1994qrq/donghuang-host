package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
)

// Legacy fixture shorthand is test-only. Production callers must supply a context.
func (a *Agent) runCheck(r checkRequest, z *aliaser) (map[string]any, ChatCheck) {
	return a.runCheckContext(context.Background(), r, z, nil)
}
func (s *chatOutputSession) ask(a *Agent, chain []intelligence.Provider, payload any, round int) (chatReply, string, error) {
	return s.askContext(context.Background(), a, chain, payload, round)
}

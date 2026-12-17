package hostagent

import (
	"testing"
	"time"
)

func TestHostAllInInvalidDraftDoesNotSpendExecutionBudget(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now()
	plan := RepairPlan{Title: "unapproved free command", Commands: []RepairCommand{{Argv: []string{"/bin/sh", "-c", "true"}}}, RollbackBoundary: "not reversible"}
	a.chats = []Conversation{{ID: "invalid", Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "draft", Checks: []ChatCheck{{Tool: "file_info", Target: "/srv/example", Result: "observed", ObservedAt: now}}, Suggestions: []ChatSuggestion{{ID: "invalid", Repair: &plan}}}}}}
	a.autonomy.Cases = []autonomyCase{{ID: "invalid", ConversationID: "invalid", State: "investigating"}}
	a.consumeAutonomyReply(&a.autonomy.Cases[0], c, p, now)
	if len(a.autonomy.Reservations) != 0 || !a.autonomy.Cases[0].ReservedAt.IsZero() {
		t.Fatal("unexecutable draft consumed the finite execution budget", a.autonomy.Reservations)
	}
}

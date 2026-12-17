package hostagent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestJournalFollowerCompletionDistinguishesCleanupFromCallerCancellation(t *testing.T) {
	scanFailure := errors.New("fixture storage failure")
	processFailure := errors.New("fixture process exit failure")
	for _, tc := range []struct {
		name                     string
		scan, wait, parent, want error
		interrupted              bool
	}{
		{"EOF", nil, nil, nil, nil, true},
		{"internal cleanup canceled", nil, context.Canceled, nil, nil, true},
		{"caller canceled", nil, context.Canceled, context.Canceled, context.Canceled, false},
		{"caller deadline", nil, processFailure, context.DeadlineExceeded, context.DeadlineExceeded, false},
		{"scan failure wins", scanFailure, context.Canceled, context.Canceled, scanFailure, false},
		{"process failure retained", nil, processFailure, nil, processFailure, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := journalFollowerResult(tc.scan, tc.wait, tc.parent)
			if err == nil || strings.Contains(err.Error(), "unexpectedly ended") != tc.interrupted {
				t.Fatal("incorrect completion category", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal("original failure lost", err)
			}
			if tc.interrupted && errors.Is(err, context.Canceled) {
				t.Fatal("internal cleanup appeared as caller cancellation", err)
			}
		})
	}
}

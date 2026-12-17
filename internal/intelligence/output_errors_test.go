package intelligence

import (
	"fmt"
	"testing"
)

func TestOutputSentinelsRetainClassificationWithoutTrippingTransportBreaker(t *testing.T) {
	for _, item := range []struct {
		err  error
		code string
	}{
		{ErrOutputTokenLimit, "output_token_limit"}, {ErrOutputBodyLimit, "output_body_limit"},
		{ErrOutputEmpty, "output_empty"}, {ErrOutputChoices, "output_choices"},
		{ErrOutputNoJSON, "output_no_json"}, {ErrOutputJSON, "output_json"},
		{ErrOutputSchema, "output_schema"}, {ErrOutputIncomplete, "output_incomplete"},
	} {
		t.Run(item.code, func(t *testing.T) {
			wrapped := fmt.Errorf("safe diagnostic: %w", item.err)
			if OutputFailureCode(wrapped) != item.code || FailureKind(item.err) != "output" || FailureKind(wrapped) != "output" {
				t.Fatal("classification changed", wrapped)
			}
			meter := NewMeter()
			for i := 0; i < transientTrip+1; i++ {
				meter.Record(Call{Profile: "fixture", Kind: FailureKind(wrapped), Error: wrapped.Error()})
			}
			if !meter.Available("fixture") {
				t.Fatal("output failure tripped transport breaker")
			}
		})
	}
}

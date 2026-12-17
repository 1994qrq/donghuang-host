package intelligence

import "errors"

// Output errors carry no model content. They may safely be retained alongside
// a conversation after the rolling provider-call history has expired.
var (
	ErrOutputTokenLimit = errors.New("model output exceeded token budget")
	ErrOutputBodyLimit  = errors.New("model response body exceeds size limit")
	ErrOutputEmpty      = errors.New("model returned empty content")
	ErrOutputChoices    = errors.New("model returned invalid choice count")
	ErrOutputNoJSON     = errors.New("model returned no JSON object")
	ErrOutputJSON       = errors.New("model returned malformed JSON")
	ErrOutputSchema     = errors.New("model returned wrong JSON field type")
	ErrOutputIncomplete = errors.New("model returned incomplete structured JSON")
)

func OutputFailureCode(err error) string {
	for _, item := range []struct {
		err  error
		code string
	}{
		{ErrOutputTokenLimit, "output_token_limit"},
		{ErrOutputBodyLimit, "output_body_limit"},
		{ErrOutputEmpty, "output_empty"},
		{ErrOutputChoices, "output_choices"},
		{ErrOutputNoJSON, "output_no_json"},
		{ErrOutputJSON, "output_json"},
		{ErrOutputSchema, "output_schema"},
		{ErrOutputIncomplete, "output_incomplete"},
	} {
		if errors.Is(err, item.err) {
			return item.code
		}
	}
	return ""
}

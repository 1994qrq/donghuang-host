package defense

import "testing"

func TestProtocolValidationSeparatesJevAndModels(t *testing.T) {
	c := DefaultConfig()
	c.Jev.Protocol = "anthropic"
	if c.Validate() == nil {
		t.Fatal("Jev accepted a model protocol")
	}
	c.Jev.Protocol = ""
	c.LLM.Protocol = "not-a-protocol"
	if c.Validate() == nil {
		t.Fatal("unknown model protocol accepted")
	}
}

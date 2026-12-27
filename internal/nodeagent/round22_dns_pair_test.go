package nodeagent

import "testing"

// Round 22: secondary address config must be a distinct
// specific IPv4 of the same host; duplicate is rejected and
// a lone public/bind value implies the other.
func TestRound22SecondaryConfigValidation(t *testing.T) {
	mk := func() *InstanceConfig {
		return &InstanceConfig{
			Name: "n", BindIP: "203.0.113.10",
			PublicIP: "203.0.113.10",
			DataDir:  t.TempDir(),
		}
	}
	c := mk()
	c.SecondaryBindIP = "203.0.113.10"
	if err := c.applyDefaultsAndValidate(); err == nil {
		t.Fatal("duplicate secondary accepted")
	}
	c = mk()
	c.SecondaryPublicIP = "203.0.113.11"
	if err := c.applyDefaultsAndValidate(); err != nil {
		t.Fatalf("valid secondary rejected: %v", err)
	}
	if c.SecondaryBindIP != "203.0.113.11" {
		t.Fatalf("secondary bind not implied: %q", c.SecondaryBindIP)
	}
	c = mk()
	c.SecondaryBindIP = "0.0.0.0"
	if err := c.applyDefaultsAndValidate(); err == nil {
		t.Fatal("wildcard secondary accepted")
	}
}

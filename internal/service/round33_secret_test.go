package service

import "testing"

func TestGenerateRegisterSecretShortReadable(t *testing.T) {
	for i := 0; i < 50; i++ {
		s := GenerateRegisterSecret()
		if len(s) != 8 {
			t.Fatalf("secret %q len %d, want 8", s, len(s))
		}
		for _, r := range s {
			if r == '0' || r == '1' || r == 'l' || r == 'i' || r == 'o' {
				t.Fatalf("ambiguous char in %q", s)
			}
		}
	}
}

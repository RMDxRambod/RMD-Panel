package logsample

import "testing"

func TestSamplerCounts(t *testing.T) {
	s := New(128)
	for i := 0; i < 300; i++ {
		s.Printf("event %d", i)
	}
	if s.Count() != 300 {
		t.Fatalf("count=%d", s.Count())
	}
}

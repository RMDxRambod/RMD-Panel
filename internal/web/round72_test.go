package web

import (
	"math"
	"testing"
)

func TestRound72GwNumFailsClosed(t *testing.T) {
	for _, v := range []any{true, false, "NaN", "+Inf", "-Inf", math.NaN(), math.Inf(1)} {
		if _, ok := gwNum(v); ok {
			t.Errorf("gwNum(%v) accepted, want reject", v)
		}
	}
	if f, ok := gwNum("12.5"); !ok || f != 12.5 {
		t.Errorf("gwNum(12.5) = %v,%v", f, ok)
	}
}

package proxy

import (
	"bytes"
	"net"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// byteRecorder captures the exact bytes of every Write.
type byteRecorder struct {
	net.Conn
	writes [][]byte
}

func (r *byteRecorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, append([]byte(nil), p...))
	return len(p), nil
}

// Round 48: fragmentation cuts inside the SNI hostname instead of
// finely chunking the whole ClientHello. The shipped chunk=2/delay=5ms
// defaults paid ~315 ms on every TLS relay; the SNI cut pays two gaps
// and still never puts the whole hostname in one segment.
func TestRound48FragmentationCutsInsideSNI(t *testing.T) {
	host := "auth.np.ac.playstation.net"
	// A hello-shaped payload: filler, the server_name entry header
	// (name_type + length) and the name, then more filler.
	data := bytes.Repeat([]byte{0x16, 0x03, 0x01}, 80)
	data = append(data, sniHostName, byte(len(host)>>8), byte(len(host)))
	data = append(data, host...)
	data = append(data, bytes.Repeat([]byte{0x2a}, 400)...)

	r := &byteRecorder{}
	start := time.Now()
	if err := SendFragmented(r, data, host, 2, 5); err != nil {
		t.Fatalf("SendFragmented returned %v", err)
	}
	elapsed := time.Since(start)

	if len(r.writes) != 3 {
		t.Fatalf("made %d writes, want 3 (two cuts inside the SNI name)", len(r.writes))
	}
	var joined []byte
	for i, w := range r.writes {
		if bytes.Contains(bytes.ToLower(w), []byte(host)) {
			t.Errorf("write %d carries the whole hostname in one segment", i)
		}
		joined = append(joined, w...)
	}
	if !bytes.Equal(joined, data) {
		t.Error("fragmented writes do not reassemble to the original hello")
	}
	// Two 5 ms gaps, not sixty-three. The bound is loose for loaded
	// CI but far under the old ~315 ms.
	if elapsed > 100*time.Millisecond {
		t.Errorf("SendFragmented took %v, want two gaps (~10ms), not the old ~315ms", elapsed)
	}
}

// The fallback (hostname not locatable, e.g. split across TLS
// records) is still bounded by the fragment budget whatever the
// config says, and by the write cap.
func TestRound48FragmentationFallbackIsBounded(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 4096)
	r := &byteRecorder{}
	start := time.Now()
	if err := SendFragmented(r, data, "missing.example.com", 2, 5); err != nil {
		t.Fatalf("SendFragmented returned %v", err)
	}
	if len(r.writes) > maxFragments {
		t.Errorf("made %d writes, want at most %d", len(r.writes), maxFragments)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("fallback took %v, want within the %v budget (plus timer slack)", elapsed, maxFragmentBudget)
	}
	if maxFragmentBudget > 25*time.Millisecond {
		t.Errorf("maxFragmentBudget = %v, want at most 25ms", maxFragmentBudget)
	}
}

// Round 48: a relay idle window below fifteen minutes severs
// silent-but-healthy game presence/chat sessions. The floor applies
// to the shipped 120 s wiring as well as to an unset timeout, and a
// configured value is capped so a slot cannot be pinned forever.
func TestRound48IdleTimeoutFloor(t *testing.T) {
	for _, tc := range []struct {
		set  time.Duration
		want time.Duration
	}{
		{0, 15 * time.Minute},
		{120 * time.Second, 15 * time.Minute},
		{10 * time.Second, 15 * time.Minute},
		{20 * time.Minute, 20 * time.Minute},
		{24 * time.Hour, time.Hour},
	} {
		s := NewServer(database.SNIProxySettings{Timeout: tc.set}, "127.0.0.1", "", nil)
		if got := s.idleTimeout(); got != tc.want {
			t.Errorf("idleTimeout with Timeout=%v = %v, want %v", tc.set, got, tc.want)
		}
	}
}

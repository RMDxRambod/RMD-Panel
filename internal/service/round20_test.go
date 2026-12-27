package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
)

// Round 20 bug 2: the per-query path must not prune both maps on
// every query; the sweep is lazy/periodic and the cap still holds.
func TestRound20LastSeenLazyPrune(t *testing.T) {
	s := NewStatsService(nil, nil, nil)
	defer s.Close()
	now := time.Now()
	// One expired entry + a fresh query: first record prunes.
	s.recordLastSeen(database.QueryLogItem{
		Timestamp: now.Add(-8 * 24 * time.Hour), ClientIP: "203.0.113.1",
		AccountName: "old", Protocol: "UDP",
	})
	s.recordLastSeen(database.QueryLogItem{
		Timestamp: now, ClientIP: "203.0.113.2",
		AccountName: "new", Protocol: "UDP",
	})
	s.lastSeenMu.RLock()
	_, oldKept := s.lastSeenByIP["203.0.113.1"]
	prunedAt := s.lastSeenPrunedAt
	s.lastSeenMu.RUnlock()
	if oldKept {
		t.Fatal("expired entry survived the first prune")
	}
	if !prunedAt.Equal(now) {
		t.Fatalf("prunedAt = %v, want %v", prunedAt, now)
	}
	// Inside the interval an expired entry is NOT swept per query.
	s.lastSeenMu.Lock()
	s.lastSeenByIP["203.0.113.3"] = LastSeenQuery{
		ClientIP: "203.0.113.3", At: now.Add(-8 * 24 * time.Hour),
	}
	s.lastSeenMu.Unlock()
	s.recordLastSeen(database.QueryLogItem{
		Timestamp: now.Add(time.Second), ClientIP: "203.0.113.4",
		AccountName: "new", Protocol: "UDP",
	})
	s.lastSeenMu.RLock()
	_, kept := s.lastSeenByIP["203.0.113.3"]
	s.lastSeenMu.RUnlock()
	if !kept {
		t.Fatal("prune ran inside the interval (per-query sweep is back)")
	}
	// After the interval the sweep runs again.
	s.recordLastSeen(database.QueryLogItem{
		Timestamp: now.Add(2 * time.Minute), ClientIP: "203.0.113.5",
		AccountName: "new", Protocol: "UDP",
	})
	s.lastSeenMu.RLock()
	_, kept = s.lastSeenByIP["203.0.113.3"]
	s.lastSeenMu.RUnlock()
	if kept {
		t.Fatal("expired entry survived the periodic prune")
	}
}

// BenchmarkRecordLastSeen is the bug-2 hot path: with both maps
// near cap, one record must stay O(1)-ish, not O(entries).
func BenchmarkRecordLastSeen(b *testing.B) {
	s := NewStatsService(nil, nil, nil)
	defer s.Close()
	now := time.Now()
	for i := 0; i < lastSeenMaxEntries; i++ {
		s.recordLastSeen(database.QueryLogItem{
			Timestamp:   now,
			ClientIP:    fmt.Sprintf("203.0.%d.%d", i/256, i%256),
			AccountName: fmt.Sprintf("acct-%d", i),
			Protocol:    "UDP",
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.recordLastSeen(database.QueryLogItem{
			Timestamp:   now.Add(time.Duration(i) * time.Millisecond),
			ClientIP:    "198.51.100.7",
			AccountName: "acct-1",
			Protocol:    "UDP",
		})
	}
}

// Round 20 bug 14: an idempotency record past retention must not
// replay; the key executes fresh and the corpse is purged.
func TestRound20IdempotencyExpiredRecordReexecutes(t *testing.T) {
	dir := t.TempDir()
	cipher, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "k.key"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(dir, "t.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	caller, key, path := "caller-1", "key-1", "/api/clients"
	sum := sha256.Sum256([]byte(caller + "|POST|" + path + "|" + key))
	hash := hex.EncodeToString(sum[:])
	expired := time.Now().Unix() - database.IdempotencyRetentionSecs - 3600
	if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Idempotency = append(st.Idempotency, database.PublicIdempotencyRecord{
			Key: hash, Status: http.StatusCreated, Body: `{"old":true}`,
			CreatedAt: expired,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runs := 0
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", key)
	rec := httptest.NewRecorder()
	RunPublicIdempotent(db, rec, req, caller,
		func(w http.ResponseWriter, status int, code, message string) {
			t.Errorf("refused: %d %s %s", status, code, message)
		},
		func(w http.ResponseWriter) {
			runs++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"new":true}`))
		})
	if runs != 1 {
		t.Fatalf("runs = %d, want 1 fresh execution", runs)
	}
	if rec.Header().Get("Idempotency-Replayed") == "true" ||
		!strings.Contains(rec.Body.String(), `"new"`) {
		t.Fatalf("expired record replayed: %s", rec.Body.String())
	}
	st := db.LoadPublicAPIState()
	if len(st.Idempotency) != 1 || st.Idempotency[0].CreatedAt <= expired ||
		!strings.Contains(st.Idempotency[0].Body, `"new"`) {
		t.Fatalf("state after re-execute = %+v", st.Idempotency)
	}
}

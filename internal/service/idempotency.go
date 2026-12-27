package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
)

// Public-API idempotency, shared by every surface that documents
// Idempotency-Key (round 13): the wallet operations in the web
// package and POST /clients in the REST router used to be two
// implementations — in fact the clients route documented the
// header and never honoured it, so a retried create minted a
// second account. One runner now backs both, at exactly the
// wallet's level:
//
//   - no header: run plain;
//   - same caller + route + key + payload: replay the first
//     response (status, body, Location/Content-Type);
//   - same key, different payload: 409 idempotency_conflict;
//   - a pending reservation (crash or store failure after the
//     operation may have executed): 409 idempotency_pending —
//     re-running could apply the operation twice;
//   - the reservation is stored BEFORE executing, a 4xx outcome
//     drops it (validation failures stay retryable with a
//     corrected payload), a 5xx outcome keeps it pending (the
//     operation may have half-executed; a retry must not run it
//     again), and a full store refuses before anything executes.
//
// The mutex serialises check-execute-record across both surfaces
// so two concurrent retries with one key cannot both execute.

var publicIdempotencyMu sync.Mutex

// IdempotencyErrorWriter renders one of the runner's own refusals
// in the calling surface's error envelope.
type IdempotencyErrorWriter func(w http.ResponseWriter, status int, code, message string)

type idempotencyRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
	header http.Header
}

func (p *idempotencyRecorder) Header() http.Header {
	if p.header == nil {
		p.header = http.Header{}
	}
	return p.header
}
func (p *idempotencyRecorder) WriteHeader(status int) { p.status = status }
func (p *idempotencyRecorder) Write(b []byte) (int, error) {
	return p.body.Write(b)
}

// RunPublicIdempotent executes run at most once per
// (callerID, method, path, Idempotency-Key). callerID namespaces
// the key to the authenticated identity (master / scoped key id /
// session) so one caller can never replay another's response —
// a client-create response carries credentials.
func RunPublicIdempotent(db *database.DB, w http.ResponseWriter, r *http.Request,
	callerID string, writeErr IdempotencyErrorWriter, run func(http.ResponseWriter)) {
	header := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if header == "" || db == nil {
		run(w)
		return
	}
	// Read the payload first: the record pins its hash, so the
	// same key with a different payload is a 409 instead of
	// replaying the first operation's response. The body is
	// restored for the handler.
	var payload []byte
	if r.Body != nil {
		payload, _ = io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		r.Body = io.NopCloser(bytes.NewReader(payload))
	}
	bodySum := sha256.Sum256(payload)
	bodyHash := hex.EncodeToString(bodySum[:])
	publicIdempotencyMu.Lock()
	defer publicIdempotencyMu.Unlock()
	path := r.URL.Path
	for _, prefix := range []string{"/api/v1/", "/api/v2/"} {
		if strings.HasPrefix(path, prefix) {
			path = "/api/" + strings.TrimPrefix(path, prefix)
			break
		}
	}
	sum := sha256.Sum256([]byte(callerID + "|" + r.Method + "|" + path + "|" + header))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	st := db.LoadPublicAPIState()
	for _, rec := range st.Idempotency {
		if rec.Key != hash {
			continue
		}
		// Round 20: a record past its retention window is dead
		// — it must not replay (or conflict/pending-block) a
		// fresh request reusing the key. It is purged in the
		// reservation write below.
		if rec.CreatedAt < now-database.IdempotencyRetentionSecs {
			continue
		}
		if rec.BodyHash != "" && rec.BodyHash != bodyHash {
			writeErr(w, http.StatusConflict, "idempotency_conflict",
				"Idempotency-Key was already used with a different payload")
			return
		}
		if rec.Pending {
			// A previous attempt reserved this key and its
			// outcome was never pinned (crash or store failure
			// after the operation may have executed). Refusing
			// is the only safe answer: re-running could apply
			// it twice.
			writeErr(w, http.StatusConflict, "idempotency_pending",
				"a previous request with this Idempotency-Key did not finish; reconcile before retrying with a new key")
			return
		}
		for k, vs := range rec.Headers {
			w.Header()[k] = append([]string(nil), vs...)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.Header().Set("Idempotency-Replayed", "true")
		w.WriteHeader(rec.Status)
		_, _ = w.Write([]byte(rec.Body))
		return
	}
	// Capacity: unexpired records are never evicted to make room,
	// so a full store refuses BEFORE anything executes.
	live := 0
	for _, rec := range st.Idempotency {
		if rec.CreatedAt >= now-database.IdempotencyRetentionSecs {
			live++
		}
	}
	if live >= database.MaxPublicIdempotency {
		writeErr(w, http.StatusServiceUnavailable, "idempotency_store_full",
			"idempotency record store is full; retry later")
		return
	}
	// Reserve BEFORE executing: if storing the outcome later
	// fails, the pending record blocks a double-executing retry.
	if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		// Purge expired records in the same write (round 20),
		// so the fresh reservation is the ONLY record for this
		// key — the outcome pin below updates by key and must
		// never land on the expired corpse.
		kept := st.Idempotency[:0]
		for _, existing := range st.Idempotency {
			if existing.CreatedAt >= now-database.IdempotencyRetentionSecs {
				kept = append(kept, existing)
			}
		}
		st.Idempotency = append(kept, database.PublicIdempotencyRecord{
			Key: hash, BodyHash: bodyHash, Pending: true, CreatedAt: now,
		})
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal",
			"idempotency record could not be stored; operation not executed")
		return
	}
	rec := &idempotencyRecorder{ResponseWriter: w, status: http.StatusOK}
	run(rec)
	body := rec.body.Bytes()
	if rec.status >= 500 {
		// Unknown outcome: the operation may have executed
		// before failing (e.g. client created, node bump 500).
		// Keep the pending reservation so a retry with this key
		// is refused instead of executing a second time; the
		// 5xx itself is still returned below.
	} else if rec.status >= 400 {
		// Validation/insufficient-funds outcomes stay retryable:
		// drop the reservation so a corrected payload can run.
		// If the drop fails the pending record remains and blocks
		// retries — safe side, never a double execution.
		_ = db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
			kept := st.Idempotency[:0]
			for _, existing := range st.Idempotency {
				if existing.Key != hash {
					kept = append(kept, existing)
				}
			}
			st.Idempotency = kept
			return nil
		})
	} else if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		for i := range st.Idempotency {
			if st.Idempotency[i].Key == hash {
				st.Idempotency[i].Pending = false
				st.Idempotency[i].Status = rec.status
				st.Idempotency[i].Body = string(body)
				// Only the headers a replay needs to be the same
				// answer (a create's Location, the content type);
				// never cookies or auth material.
				headers := map[string][]string{}
				for _, k := range []string{"Location", "Content-Type"} {
					if vs := rec.Header()[k]; len(vs) > 0 {
						headers[k] = append([]string(nil), vs...)
					}
				}
				if len(headers) > 0 {
					st.Idempotency[i].Headers = headers
				}
				return nil
			}
		}
		return nil
	}); err != nil {
		// Executed, outcome unpinned, pending record stays:
		// report the unknown outcome honestly; a retry with this
		// key gets idempotency_pending, not a second execution.
		writeErr(w, http.StatusInternalServerError, "internal",
			"operation executed but its idempotency record could not be stored; do not retry with a new key without reconciling")
		return
	}
	for k, vs := range rec.Header() {
		w.Header()[k] = vs
	}
	w.WriteHeader(rec.status)
	_, _ = w.Write(body)
}

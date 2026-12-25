package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"whiteprivatedns/internal/httpx"
)

// One-time SSE tickets (v2.1.0 A-06 remediation).
//
// EventSource cannot set headers, so the live-log stream used to accept the
// long-lived session token in the query string — a credential that leaks into
// access logs, browser history and Referer headers. The fix keeps the query
// string but never puts a long-lived credential in it: the dashboard exchanges
// its Bearer token once, via POST, for a ticket that is single-use and expires
// in 60 seconds. An intercepted URL therefore buys an attacker nothing after
// the first connection, and nothing at all if it is captured before use.

const (
	sseTicketTTL  = 60 * time.Second
	sseTicketSize = 16 // 128 bits of entropy
	// Caps: one session may hold a handful of outstanding tickets
	// (tabs reconnecting), and the store as a whole is bounded.
	sseTicketsPerSession = 8
	sseTicketsGlobalCap  = 256
)

type sseTicket struct {
	expiry      time.Time
	sessionHash string // sha256 of the minting session token
}

// sseTicketStore holds outstanding tickets. The mutex is fine at this scale:
// one ticket per operator tab connecting, not per query.
type sseTicketStore struct {
	mu      sync.Mutex
	tickets map[string]sseTicket
}

func newSSETicketStore() *sseTicketStore {
	return &sseTicketStore{tickets: make(map[string]sseTicket)}
}

func sessionHashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// mint creates a fresh ticket bound to nothing but itself; the stream handler
// validates the caller's real credential separately after the redirect-free
// connect. Tickets are not tokens: they authorize exactly one /events/stream
// or /api/stream/queries handshake within the TTL and are consumed on use.
func (s *sseTicketStore) mint(sessionToken string) string {
	b := make([]byte, sseTicketSize)
	_, _ = rand.Read(b)
	ticket := hex.EncodeToString(b)
	hash := sessionHashOf(sessionToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, t := range s.tickets {
		if t.expiry.Before(now) {
			delete(s.tickets, k)
		}
	}
	// Per-session cap: evict this session's oldest tickets.
	for {
		count := 0
		oldestKey := ""
		var oldestExp time.Time
		for k, t := range s.tickets {
			if t.sessionHash == hash {
				count++
				if oldestKey == "" || t.expiry.Before(oldestExp) {
					oldestKey, oldestExp = k, t.expiry
				}
			}
		}
		if count < sseTicketsPerSession || oldestKey == "" {
			break
		}
		delete(s.tickets, oldestKey)
	}
	if len(s.tickets) >= sseTicketsGlobalCap {
		// Global cap: evict the globally oldest.
		oldestKey := ""
		var oldestExp time.Time
		for k, t := range s.tickets {
			if oldestKey == "" || t.expiry.Before(oldestExp) {
				oldestKey, oldestExp = k, t.expiry
			}
		}
		delete(s.tickets, oldestKey)
	}
	s.tickets[ticket] = sseTicket{expiry: now.Add(sseTicketTTL), sessionHash: hash}
	return ticket
}

// consume validates and burns a ticket in one step, returning the
// minting session's hash so the caller can verify that session is
// still alive (a ticket must die with its session).
func (s *sseTicketStore) consume(ticket string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[ticket]
	if !ok || t.expiry.Before(time.Now()) {
		if ok {
			delete(s.tickets, ticket)
		}
		return "", false
	}
	delete(s.tickets, ticket)
	return t.sessionHash, true
}

// handleSSETicket exchanges a Bearer-authenticated request for a one-time
// ticket the EventSource can carry in its URL. POST only, auth required —
// the same gate as every other dashboard call, which is what makes the
// ticket's brevity safe.
func (ws *WebServer) handleSSETicket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	// The ticket is minted only for a caller already holding a valid session;
	// authGate with allowQueryToken=false keeps the query-string path out of
	// the exchange too.
	_ = r.Body.Close()
	ticket := ws.sseTickets.mint(presentedSessionToken(r))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ticket":     ticket,
		"expires_in": int(sseTicketTTL.Seconds()),
	})
}

// sseTicketAuthorized reports whether the ?ticket= on the request is a live,
// unconsumed one-time ticket.
func (ws *WebServer) sseTicketAuthorized(r *http.Request) bool {
	t := r.URL.Query().Get("ticket")
	if t == "" || ws.sseTickets == nil {
		return false
	}
	hash, ok := ws.sseTickets.consume(t)
	if !ok {
		return false
	}
	// Bound to the minting session: logout / password change /
	// session expiry kills outstanding tickets too.
	return ws.sessions != nil && ws.sessions.ValidHash(hash)
}

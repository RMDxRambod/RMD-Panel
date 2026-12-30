package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

// SessionTokenPrefix is the marker every dashboard session token carries. It is
// exported so a caller that must distinguish a session from the master REST key —
// the logout route, which has a session to revoke only in the first case — reads
// the same constant the minting and validation paths use instead of re-spelling
// it.
const SessionTokenPrefix = "wpdns_session_"

const sessionPrefix = SessionTokenPrefix

// sessionTokenBytes is the entropy behind a token. 32 bytes is far past the point
// where guessing is a threat; the cost of the extra bytes is a longer header.
const sessionTokenBytes = 32

// DefaultSessionIdleTimeout is how long a session may sit unused before it is
// revoked. The absolute lifetime alone is not enough: a dashboard left open on an
// unattended machine, or a token copied out of localStorage, stays usable for the
// whole window otherwise. Two hours is long enough that an operator working
// through a settings change is never logged out mid-task.
const DefaultSessionIdleTimeout = 2 * time.Hour

// sessionTouchInterval is how stale lastSeen may get before Validate writes it
// back. Without it every authenticated request would take the write lock; with
// it, a busy dashboard takes it at most once a minute per session. It is capped
// at a quarter of the idle window, so a short idle timeout still gets refreshed
// often enough to actually behave as an idle timeout rather than an absolute one.
const sessionTouchInterval = time.Minute

// SessionIdentity is who a dashboard session belongs to and what role
// they hold: "admin" (full), "operator" (clients/policies, no settings)
// or "viewer" (read-only). The primary account is always admin+primary.
type SessionIdentity struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Primary  bool   `json:"primary"`
}

type session struct {
	identity SessionIdentity
	// expires is the hard ceiling, set once at creation and never extended, so a
	// stolen token cannot be kept alive indefinitely by using it.
	expires time.Time
	// lastSeen slides forward as the session is used and drives the idle timeout.
	lastSeen time.Time
}

// SessionManager holds server-side dashboard login sessions.
// Session tokens are only valid while present in this in-memory store
// and are wiped on daemon restart, forcing re-authentication.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]session
	ttl      time.Duration
	idleTTL  time.Duration
	// touchAfter is the resolved lastSeen write-back interval, derived from idleTTL.
	touchAfter time.Duration
	stop       chan struct{}
	stopOnce   sync.Once
}

func NewSessionManager(ttl time.Duration) *SessionManager {
	return NewSessionManagerWithIdle(ttl, DefaultSessionIdleTimeout)
}

// NewSessionManagerWithIdle builds a manager with an explicit idle timeout. An
// idle timeout longer than the absolute lifetime is clamped, since it could never
// fire.
func NewSessionManagerWithIdle(ttl, idleTTL time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if idleTTL <= 0 {
		idleTTL = DefaultSessionIdleTimeout
	}
	if idleTTL > ttl {
		idleTTL = ttl
	}
	touchAfter := sessionTouchInterval
	if quarter := idleTTL / 4; quarter < touchAfter {
		touchAfter = quarter
	}
	if touchAfter <= 0 {
		touchAfter = time.Millisecond
	}
	s := &SessionManager{
		sessions:   make(map[string]session),
		ttl:        ttl,
		idleTTL:    idleTTL,
		touchAfter: touchAfter,
		stop:       make(chan struct{}),
	}
	go s.cleanupLoop()
	return s
}

// Create mints a new random session token prefixed with wpdns_session_.
//
// The read from crypto/rand is not error-checked because as of Go 1.24 it cannot
// fail: rand.Read always fills the buffer and panics if the operating system's
// entropy source is broken. A silent short read — a token an attacker could
// guess — is therefore not a state this function can reach.
func (s *SessionManager) Create() string {
	return s.CreateFor(SessionIdentity{Role: "admin", Primary: true})
}

// CreateFor mints a session bound to an identity (multi-admin panels).
func (s *SessionManager) CreateFor(id SessionIdentity) string {
	if id.Role == "" {
		id.Role = "admin"
	}
	b := make([]byte, sessionTokenBytes)
	rand.Read(b) //nolint:errcheck // cannot fail; panics instead (Go >= 1.24)
	token := sessionPrefix + hex.EncodeToString(b)

	now := time.Now()
	s.mu.Lock()
	// Round 63: cap sessions per account (oldest evicted)
	// and globally, so a leaked account cannot grow the
	// session table (and every ValidHash scan) without bound.
	const maxPerUser = 8192
	const maxGlobal = 8192
	for len(s.sessions) >= maxGlobal {
		var oldestTok string
		var oldest time.Time
		for tok, sess := range s.sessions {
			if oldestTok == "" || sess.lastSeen.Before(oldest) {
				oldestTok, oldest = tok, sess.lastSeen
			}
		}
		delete(s.sessions, oldestTok)
	}
	mine := 0
	for _, sess := range s.sessions {
		if sess.identity.Username == id.Username && sess.identity.Role == id.Role {
			mine++
		}
	}
	for mine >= maxPerUser {
		var oldestTok string
		var oldest time.Time
		for tok, sess := range s.sessions {
			if sess.identity.Username == id.Username && sess.identity.Role == id.Role &&
				(oldestTok == "" || sess.lastSeen.Before(oldest)) {
				oldestTok, oldest = tok, sess.lastSeen
			}
		}
		if oldestTok == "" {
			break
		}
		delete(s.sessions, oldestTok)
		mine--
	}
	s.sessions[token] = session{identity: id, expires: now.Add(s.ttl), lastSeen: now}
	s.mu.Unlock()
	return token
}

// Identity returns the identity bound to a live session token.
func (s *SessionManager) Identity(token string) (SessionIdentity, bool) {
	if s == nil || !s.Validate(token) {
		return SessionIdentity{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[token]
	if !ok {
		return SessionIdentity{}, false
	}
	id := sess.identity
	if id.Role == "" {
		id.Role = "admin"
		id.Primary = true
	}
	return id, true
}

// DeleteForUser revokes every session of one account (disable/delete/
// password change of a panel admin).
func (s *SessionManager) DeleteForUser(username string) {
	s.DeleteForUserExcept(username, "")
}

// DeleteForUserExcept revokes every session of one account except
// keepToken (round 34: a reseller changing their own password stays
// signed in on the current session while every other — possibly
// stolen — session dies, host parity).
func (s *SessionManager) DeleteForUserExcept(username, keepToken string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok, sess := range s.sessions {
		if sess.identity.Username == username && tok != keepToken {
			delete(s.sessions, tok)
		}
	}
}

// Validate reports whether the token is a live session, and marks it as used.
// A token that is past its absolute lifetime or has been idle too long is revoked
// rather than merely rejected, so a replay cannot keep probing it.
func (s *SessionManager) Validate(token string) bool {
	if !strings.HasPrefix(token, sessionPrefix) {
		return false
	}
	s.mu.RLock()
	sess, ok := s.sessions[token]
	idleTTL := s.idleTTL
	touchAfter := s.touchAfter
	s.mu.RUnlock()
	if !ok {
		return false
	}

	now := time.Now()
	if now.After(sess.expires) || now.Sub(sess.lastSeen) > idleTTL {
		s.Delete(token)
		return false
	}

	if now.Sub(sess.lastSeen) >= touchAfter {
		s.mu.Lock()
		// Re-read: the session may have been revoked while the lock was released.
		cur, still := s.sessions[token]
		if still {
			cur.lastSeen = now
			s.sessions[token] = cur
		}
		s.mu.Unlock()
		// Round 58: a session deleted during the touch is
		// revoked, not valid -- returning true let the
		// request race into the primary-admin fallback.
		if !still {
			return false
		}
	}
	return true
}

// ValidHash reports whether a live session exists whose token
// hashes (sha256 hex) to hash. SSE tickets bind to this hash so
// they die with their session without storing the token itself.
func (s *SessionManager) ValidHash(hash string) bool {
	if s == nil || hash == "" {
		return false
	}
	s.mu.RLock()
	tokens := make([]string, 0, len(s.sessions))
	for tok := range s.sessions {
		tokens = append(tokens, tok)
	}
	s.mu.RUnlock()
	for _, tok := range tokens {
		sum := sha256.Sum256([]byte(tok))
		if hex.EncodeToString(sum[:]) == hash {
			return s.Validate(tok)
		}
	}
	return false
}

// DeleteAll revokes all active sessions (e.g. after admin password change).
func (s *SessionManager) DeleteAll() {
	s.mu.Lock()
	s.sessions = make(map[string]session)
	s.mu.Unlock()
}

// Delete revokes a single session token (logout / expiry).
func (s *SessionManager) Delete(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// Count returns the number of stored sessions, expired ones included until the
// next sweep. Used by diagnostics and tests.
func (s *SessionManager) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// SetIdleTimeout adjusts the idle window at runtime (Phase D): the dashboard's
// settings card can tighten or relax it without a restart. The floor of one
// minute keeps a zero/negative save from turning the panel into an immediate
// log-out loop; the ceiling stays clamped to the absolute lifetime as in the
// constructor. The touch interval rides along, so a shorter window still gets
// refreshed often enough to behave as an idle timeout.
func (s *SessionManager) SetIdleTimeout(idleTTL time.Duration) {
	if idleTTL < time.Minute {
		idleTTL = time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if idleTTL > s.ttl {
		idleTTL = s.ttl
	}
	s.idleTTL = idleTTL
	touchAfter := sessionTouchInterval
	if quarter := idleTTL / 4; quarter < touchAfter {
		touchAfter = quarter
	}
	if touchAfter <= 0 {
		touchAfter = time.Millisecond
	}
	s.touchAfter = touchAfter
}

// IdleTimeout reports the window in force, for the settings card to display.
func (s *SessionManager) IdleTimeout() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.idleTTL
}

// Close stops the background sweep. Safe to call more than once.
func (s *SessionManager) Close() {
	s.stopOnce.Do(func() { close(s.stop) })
}

func (s *SessionManager) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for tok, sess := range s.sessions {
				if now.After(sess.expires) || now.Sub(sess.lastSeen) > s.idleTTL {
					delete(s.sessions, tok)
				}
			}
			s.mu.Unlock()
		}
	}
}

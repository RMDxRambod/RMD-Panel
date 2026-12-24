package acme

// End-to-end tests for shortlived IP issuance against a fake ACME server
// that speaks enough RFC 8555 to drive the real Issue flow: directory,
// newNonce, newAccount (register + existing-account update), newOrder,
// authorization with an http-01 challenge, challenge accept, finalize with
// a CSR, and certificate download. The fake verifies every JWS it receives
// (ES256 signature, kid/jwk form, protected url, single-use nonce) and
// enforces the profile rule the real CA enforces: an ip identifier must
// arrive with profile "shortlived", a dns identifier must not carry one.
// It issues ~160-hour certificates for IP orders and 90-day ones for
// domain orders, signed by a throwaway test CA.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordedOrder is one newOrder payload as the fake CA received it.
type recordedOrder struct {
	alg         string
	kid         string
	profile     *string // nil when the field was absent
	identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	// CSR SANs seen at finalize time.
	csrDNSNames []string
	csrIPs      []string
}

type fakeOrder struct {
	id         int
	identifier recordedOrder // identifiers[0] is the ordered identifier
	token      string
	authzValid bool
	finalized  bool
	certPEM    []byte
}

type fakeACME struct {
	mu     sync.Mutex
	base   string
	server *httptest.Server

	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte

	nonces   map[string]bool // issued, not yet spent
	nonceSeq int

	accountExists bool
	accountPub    *ecdsa.PublicKey
	accountJWK    struct{ Crv, Kty, X, Y string }

	orders    map[int]*fakeOrder
	nextOrder int
	recorded  []*recordedOrder

	// failNextOrderBadNonce makes the next newOrder answer badNonce once,
	// to exercise the hand-built order's nonce retry.
	failNextOrderBadNonce bool

	// manager, when set, is probed from the challenge-accept handler the
	// way the real validator's HTTP request would probe the port-80
	// listener: ChallengeResponse must answer for the identifier Host
	// (bare and with :80) while the issuance is in flight.
	manager *Manager

	errs []string
}

func newFakeACME(t *testing.T) *fakeACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake ACME test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeACME{
		caCert: caCert,
		caKey:  caKey,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		nonces: map[string]bool{},
		orders: map[int]*fakeOrder{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	f.base = f.server.URL
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeACME) directoryURL() string { return f.base + "/directory" }
func (f *fakeACME) accountURL() string   { return f.base + "/acct/1" }

func (f *fakeACME) recordErr(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs = append(f.errs, fmt.Sprintf(format, args...))
}

// requireNoErrs fails the test if the fake CA saw any protocol violation.
// Handlers record instead of calling t.Fatal: they run on server goroutines
// and the client flow should be allowed to finish (or fail) first.
func (f *fakeACME) requireNoErrs(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errs {
		t.Error("fake ACME:", e)
	}
}

// freshNonceLocked issues a nonce and remembers it as spendable once.
// Caller holds f.mu (or is in a handler section that does).
func (f *fakeACME) freshNonceLocked() string {
	f.nonceSeq++
	nonce := fmt.Sprintf("nonce-%d", f.nonceSeq)
	f.nonces[nonce] = true
	return nonce
}

// writeJSON answers with a fresh Replay-Nonce, as every ACME response must.
func (f *fakeACME) writeJSON(w http.ResponseWriter, status int, v any) {
	f.mu.Lock()
	nonce := f.freshNonceLocked()
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) writeProblem(w http.ResponseWriter, status int, problemType, detail string) {
	f.writeJSON(w, status, map[string]any{"type": problemType, "detail": detail, "status": status})
}

type jwsProtected struct {
	Alg   string `json:"alg"`
	KID   string `json:"kid"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
	JWK   *struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	} `json:"jwk"`
}

// verifyJWS checks one signed ACME POST the way a CA would: flattened JWS
// shape, ES256, protected url bound to the request URL, a nonce this
// server issued and has not seen spent, kid naming the account (or a jwk
// on the account-creation request), and a valid signature. It returns the
// decoded payload and protected header; on any violation it records the
// error, answers a problem document, and returns ok=false.
func (f *fakeACME) verifyJWS(w http.ResponseWriter, r *http.Request) (payload []byte, protected jwsProtected, ok bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.recordErr("reading JWS body: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "unreadable body")
		return nil, protected, false
	}
	var envelope struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		f.recordErr("%s: body is not a flattened JWS: %v", r.URL.Path, err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "not a JWS")
		return nil, protected, false
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	if err != nil || json.Unmarshal(protectedJSON, &protected) != nil {
		f.recordErr("%s: undecodable protected header", r.URL.Path)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "bad protected header")
		return nil, protected, false
	}
	fail := func(format string, args ...any) ([]byte, jwsProtected, bool) {
		f.recordErr("%s: %s", r.URL.Path, fmt.Sprintf(format, args...))
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", fmt.Sprintf(format, args...))
		return nil, protected, false
	}
	if protected.Alg != "ES256" {
		return fail("alg = %q, want ES256", protected.Alg)
	}
	if want := f.base + r.URL.Path; protected.URL != want {
		return fail("protected url = %q, want %q", protected.URL, want)
	}
	f.mu.Lock()
	spendable := f.nonces[protected.Nonce]
	delete(f.nonces, protected.Nonce)
	f.mu.Unlock()
	if !spendable {
		f.recordErr("%s: nonce %q was not issued by this server or was already spent", r.URL.Path, protected.Nonce)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badNonce", "unrecognised nonce")
		return nil, protected, false
	}

	// Resolve the signing key: jwk form only where a CA accepts it (account
	// creation / lookup), kid form everywhere else.
	var pub *ecdsa.PublicKey
	if protected.JWK != nil {
		if protected.KID != "" {
			return fail("protected header carries both kid and jwk")
		}
		if r.URL.Path != "/new-account" {
			return fail("jwk form used outside new-account")
		}
		jwk := protected.JWK
		if jwk.Crv != "P-256" || jwk.Kty != "EC" {
			return fail("jwk crv/kty = %q/%q, want P-256/EC", jwk.Crv, jwk.Kty)
		}
		xBytes, errX := base64.RawURLEncoding.DecodeString(jwk.X)
		yBytes, errY := base64.RawURLEncoding.DecodeString(jwk.Y)
		if errX != nil || errY != nil {
			return fail("jwk coordinates do not decode")
		}
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
		f.mu.Lock()
		if f.accountPub == nil {
			f.accountPub = pub
			f.accountJWK.Crv, f.accountJWK.Kty, f.accountJWK.X, f.accountJWK.Y = jwk.Crv, jwk.Kty, jwk.X, jwk.Y
		} else if f.accountPub.X.Cmp(pub.X) != 0 || f.accountPub.Y.Cmp(pub.Y) != 0 {
			f.mu.Unlock()
			return fail("jwk does not match the registered account key")
		}
		f.mu.Unlock()
	} else {
		if protected.KID != f.accountURL() {
			return fail("kid = %q, want account URI %q", protected.KID, f.accountURL())
		}
		f.mu.Lock()
		pub = f.accountPub
		f.mu.Unlock()
		if pub == nil {
			return fail("kid form used before any account was registered")
		}
	}

	sig, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(sig) != 64 {
		return fail("signature is %d bytes, want 64-byte raw R||S", len(sig))
	}
	digest := sha256.Sum256([]byte(envelope.Protected + "." + envelope.Payload))
	sigR := new(big.Int).SetBytes(sig[:32])
	sigS := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], sigR, sigS) {
		return fail("ES256 signature does not verify")
	}
	if envelope.Payload == "" {
		return nil, protected, true // POST-as-GET
	}
	payload, err = base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return fail("payload does not decode: %v", err)
	}
	return payload, protected, true
}

// thumbprint is the RFC 7638 JWK thumbprint of the account key, for the
// http-01 key authorization the challenge handler expects.
func (f *fakeACME) thumbprint() string {
	jwk := f.accountJWK
	canonical := fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, jwk.Crv, jwk.Kty, jwk.X, jwk.Y)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/directory":
		f.writeJSON(w, http.StatusOK, map[string]any{
			"newNonce":   f.base + "/new-nonce",
			"newAccount": f.base + "/new-account",
			"newOrder":   f.base + "/new-order",
			"revokeCert": f.base + "/revoke-cert",
			"meta": map[string]any{
				"termsOfService": f.base + "/terms",
				"profiles": map[string]any{
					"classic":    "90-day certificates",
					"shortlived": "160-hour certificates, required for IP identifiers",
				},
			},
		})
	case r.URL.Path == "/new-nonce":
		f.mu.Lock()
		nonce := f.freshNonceLocked()
		f.mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/new-account":
		f.handleNewAccount(w, r)
	case r.URL.Path == "/acct/1":
		f.handleAccountUpdate(w, r)
	case r.URL.Path == "/new-order":
		f.handleNewOrder(w, r)
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		f.handleAuthz(w, r, pathID(r.URL.Path, "/authz/"))
	case strings.HasPrefix(r.URL.Path, "/chal/"):
		f.handleChallengeAccept(w, r, pathID(r.URL.Path, "/chal/"))
	case strings.HasPrefix(r.URL.Path, "/order/") && strings.HasSuffix(r.URL.Path, "/finalize"):
		f.handleFinalize(w, r, pathID(strings.TrimSuffix(r.URL.Path, "/finalize"), "/order/"))
	case strings.HasPrefix(r.URL.Path, "/order/"):
		f.handleGetOrder(w, r, pathID(r.URL.Path, "/order/"))
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		f.handleCert(w, r, pathID(r.URL.Path, "/cert/"))
	default:
		f.recordErr("unexpected request %s %s", r.Method, r.URL.Path)
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such endpoint")
	}
}

func pathID(path, prefix string) int {
	id, _ := strconv.Atoi(strings.TrimPrefix(path, prefix))
	return id
}

func (f *fakeACME) accountBody() map[string]any {
	return map[string]any{
		"status":  "valid",
		"contact": []string{"mailto:test@example.com"},
		"orders":  f.accountURL() + "/orders",
	}
}

func (f *fakeACME) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	payload, _, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		TermsAgreed        bool     `json:"termsOfServiceAgreed"`
		Contact            []string `json:"contact"`
		OnlyReturnExisting bool     `json:"onlyReturnExisting"`
	}
	_ = json.Unmarshal(payload, &req)
	f.mu.Lock()
	exists := f.accountExists
	if !req.OnlyReturnExisting {
		f.accountExists = true
	}
	f.mu.Unlock()
	w.Header().Set("Location", f.accountURL())
	switch {
	case req.OnlyReturnExisting && !exists:
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "no account for this key")
	case exists:
		// Re-registering an existing key: 200, which x/crypto/acme turns
		// into ErrAccountAlreadyExists and ensureClient into UpdateReg.
		f.writeJSON(w, http.StatusOK, f.accountBody())
	default:
		f.writeJSON(w, http.StatusCreated, f.accountBody())
	}
}

func (f *fakeACME) handleAccountUpdate(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	w.Header().Set("Location", f.accountURL())
	f.writeJSON(w, http.StatusOK, f.accountBody())
}

func (f *fakeACME) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	payload, protected, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	failBadNonce := f.failNextOrderBadNonce
	f.failNextOrderBadNonce = false
	f.mu.Unlock()
	if failBadNonce {
		// The error response carries a fresh Replay-Nonce (writeJSON);
		// the client is expected to re-sign with it and retry.
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badNonce", "nonce expired (injected)")
		return
	}
	rec := &recordedOrder{alg: protected.Alg, kid: protected.KID}
	var req struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
		Profile *string `json:"profile"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		f.recordErr("newOrder payload does not decode: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "bad order payload")
		return
	}
	rec.profile = req.Profile
	rec.identifiers = req.Identifiers
	if len(req.Identifiers) != 1 {
		f.recordErr("newOrder carried %d identifiers, want exactly 1", len(req.Identifiers))
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "want one identifier")
		return
	}
	id := req.Identifiers[0]
	// The profile rule this whole feature exists for.
	switch id.Type {
	case "ip":
		if req.Profile == nil || *req.Profile != "shortlived" {
			f.recordErr("ip order profile = %v, want \"shortlived\"", req.Profile)
			f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "IP identifiers require the shortlived profile")
			return
		}
		if net.ParseIP(id.Value) == nil {
			f.recordErr("ip identifier %q does not parse as an IP", id.Value)
			f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "bad IP identifier")
			return
		}
	case "dns":
		if req.Profile != nil {
			f.recordErr("dns order unexpectedly carried profile %q", *req.Profile)
			f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "unexpected profile")
			return
		}
	default:
		f.recordErr("newOrder identifier type = %q", id.Type)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "unknown identifier type")
		return
	}

	f.mu.Lock()
	f.nextOrder++
	order := &fakeOrder{
		id:         f.nextOrder,
		identifier: *rec,
		token:      fmt.Sprintf("token-%d", f.nextOrder),
	}
	f.orders[order.id] = order
	f.recorded = append(f.recorded, rec)
	f.mu.Unlock()

	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", f.base, order.id))
	f.writeJSON(w, http.StatusCreated, f.orderBody(order))
}

func (f *fakeACME) orderBody(o *fakeOrder) map[string]any {
	status := "pending"
	if o.finalized {
		status = "valid"
	} else if o.authzValid {
		status = "ready"
	}
	id := o.identifier.identifiers[0]
	body := map[string]any{
		"status":         status,
		"expires":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"identifiers":    []map[string]string{{"type": id.Type, "value": id.Value}},
		"authorizations": []string{fmt.Sprintf("%s/authz/%d", f.base, o.id)},
		"finalize":       fmt.Sprintf("%s/order/%d/finalize", f.base, o.id),
	}
	if o.finalized {
		body["certificate"] = fmt.Sprintf("%s/cert/%d", f.base, o.id)
	}
	return body
}

func (f *fakeACME) lookupOrder(id int) *fakeOrder {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.orders[id]
}

func (f *fakeACME) handleAuthz(w http.ResponseWriter, r *http.Request, id int) {
	if _, _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	o := f.lookupOrder(id)
	if o == nil {
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such authorization")
		return
	}
	status := "pending"
	if o.authzValid {
		status = "valid"
	}
	ident := o.identifier.identifiers[0]
	f.writeJSON(w, http.StatusOK, map[string]any{
		"status":     status,
		"identifier": map[string]string{"type": ident.Type, "value": ident.Value},
		"expires":    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"challenges": []map[string]any{{
			"type":   "http-01",
			"url":    fmt.Sprintf("%s/chal/%d", f.base, o.id),
			"token":  o.token,
			"status": status,
		}},
	})
}

func (f *fakeACME) handleChallengeAccept(w http.ResponseWriter, r *http.Request, id int) {
	if _, _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	o := f.lookupOrder(id)
	if o == nil {
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such challenge")
		return
	}
	// Stand in for the validator's HTTP fetch: while Issue waits on this
	// acceptance, the manager must answer the token for the identifier
	// Host — the bare IP/domain and the same with :80 — and for no other
	// Host, with the exact key authorization.
	if f.manager != nil {
		ident := o.identifier.identifiers[0].Value
		wantBody := o.token + "." + f.thumbprint()
		for _, host := range []string{ident, ident + ":80"} {
			body, known := f.manager.ChallengeResponse(host, o.token)
			if !known || body != wantBody {
				f.recordErr("ChallengeResponse(%q, token) = (%q, %v), want (%q, true)", host, body, known, wantBody)
			}
		}
		if _, known := f.manager.ChallengeResponse("unrelated.example.com", o.token); known {
			f.recordErr("ChallengeResponse answered for an unrelated Host")
		}
	}
	f.mu.Lock()
	o.authzValid = true
	f.mu.Unlock()
	f.writeJSON(w, http.StatusOK, map[string]any{
		"type":   "http-01",
		"url":    fmt.Sprintf("%s/chal/%d", f.base, o.id),
		"token":  o.token,
		"status": "valid",
	})
}

func (f *fakeACME) handleGetOrder(w http.ResponseWriter, r *http.Request, id int) {
	if _, _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	o := f.lookupOrder(id)
	if o == nil {
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such order")
		return
	}
	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", f.base, o.id))
	f.writeJSON(w, http.StatusOK, f.orderBody(o))
}

func (f *fakeACME) handleFinalize(w http.ResponseWriter, r *http.Request, id int) {
	payload, _, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	o := f.lookupOrder(id)
	if o == nil {
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such order")
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		f.recordErr("finalize payload does not decode: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "bad finalize payload")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		f.recordErr("finalize CSR is not base64url: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "bad CSR encoding")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		f.recordErr("finalize CSR does not parse: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "unparseable CSR")
		return
	}
	if err := csr.CheckSignature(); err != nil {
		f.recordErr("finalize CSR signature invalid: %v", err)
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "bad CSR signature")
		return
	}

	ident := o.identifier.identifiers[0]
	f.mu.Lock()
	rec := f.recorded[o.id-1]
	rec.csrDNSNames = append([]string{}, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		rec.csrIPs = append(rec.csrIPs, ip.String())
	}
	f.mu.Unlock()

	// The CSR must prove the same identifier the order named, in the SAN
	// kind that matches it: IP SAN (and no DNS SAN) for an IP order.
	var lifetime time.Duration
	switch ident.Type {
	case "ip":
		lifetime = 160 * time.Hour
		if len(csr.DNSNames) != 0 {
			f.recordErr("IP order CSR carried DNS SANs %v, want none", csr.DNSNames)
		}
		if len(csr.IPAddresses) != 1 || !csr.IPAddresses[0].Equal(net.ParseIP(ident.Value)) {
			f.recordErr("IP order CSR IP SANs = %v, want [%s]", csr.IPAddresses, ident.Value)
			f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "CSR IP SAN mismatch")
			return
		}
	case "dns":
		lifetime = 90 * 24 * time.Hour
		if len(csr.IPAddresses) != 0 || len(csr.DNSNames) != 1 || csr.DNSNames[0] != ident.Value {
			f.recordErr("dns order CSR SANs dns=%v ip=%v, want dns=[%s]", csr.DNSNames, csr.IPAddresses, ident.Value)
			f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "CSR DNS SAN mismatch")
			return
		}
	}

	notBefore := time.Now().Add(-time.Minute).Truncate(time.Second)
	leaf := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(1000 + o.id)),
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		f.recordErr("issuing leaf: %v", err)
		f.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", "issuance failed")
		return
	}
	f.mu.Lock()
	o.finalized = true
	o.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), f.caPEM...)
	f.mu.Unlock()

	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", f.base, o.id))
	f.writeJSON(w, http.StatusOK, f.orderBody(o))
}

func (f *fakeACME) handleCert(w http.ResponseWriter, r *http.Request, id int) {
	if _, _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	o := f.lookupOrder(id)
	if o == nil || !o.finalized {
		f.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "no such certificate")
		return
	}
	f.mu.Lock()
	nonce := f.freshNonceLocked()
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(o.certPEM)
}

// TestIssueIPShortlivedEndToEnd drives Issue with a public IP through the
// fake CA twice: first registration, then the existing-account path
// (Register reports the account exists, UpdateReg returns its URI), which
// is the kid source a renewal signs its shortlived order with.
func TestIssueIPShortlivedEndToEnd(t *testing.T) {
	fake := newFakeACME(t)
	m := NewManager(fake.directoryURL(), "test@example.com", t.TempDir(), nil)
	fake.manager = m

	for run := 1; run <= 2; run++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		res, err := m.Issue(ctx, "203.0.113.10", "panel")
		cancel()
		if err != nil {
			t.Fatalf("run %d: Issue(IP) failed: %v", run, err)
		}
		if !res.Issued {
			t.Fatalf("run %d: Result.Issued = false (%s)", run, res.Detail)
		}
		leaf, err := parseLeaf(res.CertPEM)
		if err != nil {
			t.Fatalf("run %d: issued cert does not parse: %v", run, err)
		}
		if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("203.0.113.10")) {
			t.Errorf("run %d: leaf IP SANs = %v, want [203.0.113.10]", run, leaf.IPAddresses)
		}
		if len(leaf.DNSNames) != 0 {
			t.Errorf("run %d: leaf DNS SANs = %v, want none", run, leaf.DNSNames)
		}
		if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime != 160*time.Hour {
			t.Errorf("run %d: leaf lifetime = %v, want 160h", run, lifetime)
		}
		// The regression this feature must not ship: a fresh 160-hour
		// certificate reading as already due for renewal.
		if NeedsRenewal(res.CertPEM) {
			t.Errorf("run %d: fresh shortlived certificate reports NeedsRenewal", run)
		}
		keyBlock, _ := pem.Decode(res.KeyPEM)
		if keyBlock == nil {
			t.Fatalf("run %d: Result.KeyPEM is not PEM", run)
		}
		certKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
		if err != nil {
			t.Fatalf("run %d: Result.KeyPEM does not parse: %v", run, err)
		}
		if leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || leafPub.X.Cmp(certKey.PublicKey.X) != 0 || leafPub.Y.Cmp(certKey.PublicKey.Y) != 0 {
			t.Errorf("run %d: returned key does not match the leaf public key", run)
		}
		if m.accountURI != fake.accountURL() {
			t.Errorf("run %d: manager accountURI = %q, want %q", run, m.accountURI, fake.accountURL())
		}
		if len(m.AccountKey()) == 0 {
			t.Errorf("run %d: account key was not surfaced for persistence", run)
		}
	}

	fake.requireNoErrs(t)
	if len(fake.recorded) != 2 {
		t.Fatalf("fake CA recorded %d orders, want 2", len(fake.recorded))
	}
	for i, rec := range fake.recorded {
		if rec.alg != "ES256" || rec.kid != fake.accountURL() {
			t.Errorf("order %d: JWS alg/kid = %q/%q, want ES256/%q", i+1, rec.alg, rec.kid, fake.accountURL())
		}
		if rec.profile == nil || *rec.profile != "shortlived" {
			t.Errorf("order %d: profile = %v, want \"shortlived\"", i+1, rec.profile)
		}
		if len(rec.identifiers) != 1 || rec.identifiers[0].Type != "ip" || rec.identifiers[0].Value != "203.0.113.10" {
			t.Errorf("order %d: identifiers = %+v, want [{ip 203.0.113.10}]", i+1, rec.identifiers)
		}
		if len(rec.csrIPs) != 1 || rec.csrIPs[0] != "203.0.113.10" || len(rec.csrDNSNames) != 0 {
			t.Errorf("order %d: CSR SANs ip=%v dns=%v, want ip=[203.0.113.10] dns=[]", i+1, rec.csrIPs, rec.csrDNSNames)
		}
	}
}

// TestIssueDomainStillUsesClassicOrder is the domain regression guard: the
// same Issue entry point with a DNS name must keep the AuthorizeOrder path
// (dns identifier, no profile field, DNS SAN CSR, 90-day certificate).
func TestIssueDomainStillUsesClassicOrder(t *testing.T) {
	fake := newFakeACME(t)
	m := NewManager(fake.directoryURL(), "test@example.com", t.TempDir(), nil)
	fake.manager = m

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := m.Issue(ctx, "dns.example.com", "panel")
	if err != nil {
		t.Fatalf("Issue(domain) failed: %v", err)
	}
	leaf, err := parseLeaf(res.CertPEM)
	if err != nil {
		t.Fatalf("issued cert does not parse: %v", err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "dns.example.com" || len(leaf.IPAddresses) != 0 {
		t.Errorf("leaf SANs dns=%v ip=%v, want dns=[dns.example.com] ip=[]", leaf.DNSNames, leaf.IPAddresses)
	}
	if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime != 90*24*time.Hour {
		t.Errorf("leaf lifetime = %v, want 90 days", lifetime)
	}
	if NeedsRenewal(res.CertPEM) {
		t.Error("fresh 90-day certificate reports NeedsRenewal")
	}
	fake.requireNoErrs(t)
	if len(fake.recorded) != 1 {
		t.Fatalf("fake CA recorded %d orders, want 1", len(fake.recorded))
	}
	rec := fake.recorded[0]
	if rec.profile != nil {
		t.Errorf("domain order carried profile %q, want no profile field", *rec.profile)
	}
	if len(rec.identifiers) != 1 || rec.identifiers[0].Type != "dns" || rec.identifiers[0].Value != "dns.example.com" {
		t.Errorf("domain order identifiers = %+v, want [{dns dns.example.com}]", rec.identifiers)
	}
}

// TestChallengeResponseIPHost covers the Host spellings an http-01 validator
// sends for an IP order: bare address, address:80, and bracketed IPv6.
func TestChallengeResponseIPHost(t *testing.T) {
	// One manager per identifier: issuance is single-flight, so a manager
	// only ever proves one identifier at a time.
	newPending := func(identifier, token string) *Manager {
		m := NewManager("", "", t.TempDir(), nil)
		m.mu.Lock()
		m.pendingToken[token] = token + ".thumbprint"
		m.pendingDomains[normalizeHostKey(identifier)] = true
		m.mu.Unlock()
		return m
	}
	v4 := newPending("203.0.113.10", "token-ip")
	v6 := newPending("2001:db8::1", "token-ip6")

	cases := []struct {
		m     *Manager
		host  string
		token string
		ok    bool
	}{
		{v4, "203.0.113.10", "token-ip", true},
		{v4, "203.0.113.10:80", "token-ip", true},
		{v4, "203.0.113.11", "token-ip", false},
		{v4, "203.0.113.11:80", "token-ip", false},
		{v4, "[2001:db8::1]:80", "token-ip", false},
		{v6, "[2001:db8::1]", "token-ip6", true},
		{v6, "[2001:db8::1]:80", "token-ip6", true},
		{v6, "[2001:0db8:0000:0000:0000:0000:0000:0001]:80", "token-ip6", true},
		{v6, "[2001:db8::2]:80", "token-ip6", false},
		{v6, "203.0.113.10:80", "token-ip6", false},
	}
	for _, c := range cases {
		if _, ok := c.m.ChallengeResponse(c.host, c.token); ok != c.ok {
			t.Errorf("ChallengeResponse(%q, %q) ok = %v, want %v", c.host, c.token, ok, c.ok)
		}
	}
}

// makeCertPEM builds a self-signed certificate with an exact validity
// window, for NeedsRenewal arithmetic.
func makeCertPEM(t *testing.T, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "renewal-window test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestNeedsRenewalWindows pins the min(30 days, half lifetime) window for
// both certificate shapes: shortlived renews around day three, the 90-day
// certificate keeps renewing at 30 days remaining.
func TestNeedsRenewalWindows(t *testing.T) {
	start := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	shortlived := makeCertPEM(t, start, start.Add(160*time.Hour))
	classic := makeCertPEM(t, start, start.Add(90*24*time.Hour))
	twentyDay := makeCertPEM(t, start, start.Add(20*24*time.Hour))

	cases := []struct {
		name string
		cert []byte
		now  time.Time
		want bool
	}{
		// 160-hour shortlived: window is half the lifetime, 80 hours.
		{"shortlived fresh", shortlived, start, false},
		{"shortlived day 3 (88h left)", shortlived, start.Add(72 * time.Hour), false},
		{"shortlived 81h left", shortlived, start.Add(79 * time.Hour), false},
		{"shortlived 79h left", shortlived, start.Add(81 * time.Hour), true},
		{"shortlived last hour", shortlived, start.Add(159 * time.Hour), true},
		{"shortlived expired", shortlived, start.Add(161 * time.Hour), true},
		// 90-day classic: window stays capped at 30 days remaining.
		{"classic fresh", classic, start, false},
		{"classic 31d left", classic, start.Add(59 * 24 * time.Hour), false},
		{"classic 29d left", classic, start.Add(61 * 24 * time.Hour), true},
		{"classic expired", classic, start.Add(91 * 24 * time.Hour), true},
		// A lifetime between the two: half of 20 days is the window, so
		// 15 days remaining is not yet due (a flat 30-day window said due).
		{"20-day cert 15d left", twentyDay, start.Add(5 * 24 * time.Hour), false},
		{"20-day cert 9d left", twentyDay, start.Add(11 * 24 * time.Hour), true},
	}
	for _, c := range cases {
		if got := needsRenewalAt(c.cert, c.now); got != c.want {
			t.Errorf("%s: needsRenewalAt = %v, want %v", c.name, got, c.want)
		}
	}
	if !NeedsRenewal([]byte("not a certificate")) {
		t.Error("unparseable PEM must read as needs-renewal")
	}
}

// TestIssueIPRetriesBadNonce: the hand-built order POST recovers from a
// badNonce answer by re-signing with the nonce the error carried.
func TestIssueIPRetriesBadNonce(t *testing.T) {
	fake := newFakeACME(t)
	fake.failNextOrderBadNonce = true
	m := NewManager(fake.directoryURL(), "test@example.com", t.TempDir(), nil)
	fake.manager = m

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := m.Issue(ctx, "203.0.113.10", "panel")
	if err != nil {
		t.Fatalf("Issue(IP) after badNonce failed: %v", err)
	}
	if !res.Issued {
		t.Fatalf("Result.Issued = false (%s)", res.Detail)
	}
	fake.requireNoErrs(t)
	if len(fake.recorded) != 1 {
		t.Fatalf("fake CA recorded %d orders, want exactly 1 accepted order", len(fake.recorded))
	}
}

func TestParseIPIdentifier(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"203.0.113.10", "203.0.113.10", true},
		{" 203.0.113.10 ", "203.0.113.10", true},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", true},
		{"[2001:db8::1]", "2001:db8::1", true},
		{"::ffff:203.0.113.10", "203.0.113.10", true},
		{"dns.example.com", "", false},
		{"fe80::1%eth0", "", false}, // zoned: not an issuable identifier
		{"203.0.113.010", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := parseIPIdentifier(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("parseIPIdentifier(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

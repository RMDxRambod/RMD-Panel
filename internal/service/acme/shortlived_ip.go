package acme

// Shortlived IP orders.
//
// Let's Encrypt only issues certificates for IP address identifiers under
// its "shortlived" profile (~160-hour lifetime), selected by a top-level
// "profile" field in the newOrder request. golang.org/x/crypto/acme
// v0.54.0 has IPIDs for the identifier itself but no way to send that
// field: AuthorizeOrder's request struct carries only identifiers and
// notBefore/notAfter, and OrderOption is sealed. So the newOrder POST for
// an IP identifier is built and JWS-signed here by hand, and everything
// after it — GetAuthorization, Accept, WaitAuthorization, WaitOrder,
// CreateOrderCert — runs on the same x/crypto client as the domain flow,
// which already knows the account kid from registration.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// shortlivedProfile is the Let's Encrypt profile name that issues for IP
// identifiers. It rides the newOrder payload as "profile":"shortlived".
const shortlivedProfile = "shortlived"

// parseIPIdentifier reports whether s is an IP address literal (IPv4 or
// IPv6, optionally bracketed as in a Host header) and returns its canonical
// textual form — the spelling the ACME identifier, the CSR IP SAN and the
// challenge Host key all share. A zoned address (fe80::1%eth0) is not an
// identifier a CA can issue for, so it does not count as an IP here.
func parseIPIdentifier(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	// Unmap folds an IPv4-in-IPv6 spelling (::ffff:203.0.113.10) to the
	// plain IPv4 identifier the CA expects.
	return addr.Unmap().String(), true
}

// createShortlivedIPOrder places a newOrder for one IP identifier under the
// shortlived profile and returns the order in the same shape
// client.AuthorizeOrder would, so the caller continues with the client's
// authorization/finalize flow unchanged.
//
// The POST is a flattened JWS (RFC 7515) signed with the account key —
// ES256 for the P-256 keys this package generates — whose protected header
// carries alg, kid (the account URI from registration), a fresh nonce from
// the directory's newNonce endpoint, and the order URL, per RFC 8555 §6.2.
func createShortlivedIPOrder(ctx context.Context, client *acme.Client, accountKey crypto.Signer, accountURI, ip string) (*acme.Order, error) {
	if accountURI == "" {
		return nil, fmt.Errorf("shortlived IP order: ACME account URI unknown (registration returned no Location), cannot sign with kid")
	}
	ecKey, ok := accountKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("shortlived IP order: account key is %T, need ECDSA for ES256 JWS", accountKey)
	}
	dir, err := client.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if dir.OrderURL == "" {
		return nil, fmt.Errorf("shortlived IP order: directory has no newOrder endpoint")
	}
	if dir.NonceURL == "" {
		return nil, fmt.Errorf("shortlived IP order: directory has no newNonce endpoint")
	}
	httpClient := client.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	payload := struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
		Profile string `json:"profile"`
	}{Profile: shortlivedProfile}
	payload.Identifiers = append(payload.Identifiers, struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}{Type: "ip", Value: ip})

	nonce, err := fetchNonce(ctx, httpClient, dir.NonceURL)
	if err != nil {
		return nil, err
	}
	// A badNonce answer is retried with the fresh nonce the error response
	// itself carries (RFC 8555 §6.5), the same recovery x/crypto/acme
	// performs for its own posts. Any other problem is terminal: retrying
	// a rejected profile or identifier would only burn rate-limit budget.
	for attempt := 0; ; attempt++ {
		body, err := signJWS(ecKey, accountURI, nonce, dir.OrderURL, payload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, dir.OrderURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("Accept", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("shortlived IP order: %w", err)
		}
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("shortlived IP order: reading response: %w", err)
		}
		if resp.StatusCode == http.StatusCreated {
			return parseOrderResponse(resp, respBody, ip)
		}
		problem := parseProblem(resp.StatusCode, respBody)
		if problem.isBadNonce() && attempt < 2 {
			if fresh := resp.Header.Get("Replay-Nonce"); fresh != "" {
				nonce = fresh
			} else if nonce, err = fetchNonce(ctx, httpClient, dir.NonceURL); err != nil {
				return nil, err
			}
			continue
		}
		return nil, fmt.Errorf("shortlived IP order rejected: %w", problem)
	}
}

// fetchNonce takes a fresh anti-replay nonce from the directory's newNonce
// endpoint (RFC 8555 §7.2: HEAD, nonce in the Replay-Nonce header).
func fetchNonce(ctx context.Context, httpClient *http.Client, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetching ACME nonce: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return "", fmt.Errorf("fetching ACME nonce: %s", resp.Status)
	}
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("fetching ACME nonce: response carried no Replay-Nonce header")
	}
	return nonce, nil
}

// signJWS serialises payload as a flattened JWS signed by key, with the
// ACME protected header {alg, kid, nonce, url}. The account keys this
// package generates are P-256, so in practice alg is ES256; the other
// NIST curves map to their ES384/ES512 counterparts so a stored account
// key on those curves still signs correctly.
func signJWS(key *ecdsa.PrivateKey, kid, nonce, url string, payload any) ([]byte, error) {
	var (
		alg     string
		newHash func() hash.Hash
		keySize int // bytes per signature half (R and S)
	)
	switch key.Curve.Params().Name {
	case "P-256":
		alg, newHash, keySize = "ES256", sha256.New, 32
	case "P-384":
		alg, newHash, keySize = "ES384", sha512.New384, 48
	case "P-521":
		alg, newHash, keySize = "ES512", sha512.New, 66
	default:
		return nil, fmt.Errorf("shortlived IP order: unsupported account key curve %s", key.Curve.Params().Name)
	}

	protectedJSON, err := json.Marshal(struct {
		Alg   string `json:"alg"`
		KID   string `json:"kid"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
	}{Alg: alg, KID: kid, Nonce: nonce, URL: url})
	if err != nil {
		return nil, err
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	protected := base64.RawURLEncoding.EncodeToString(protectedJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	h := newHash()
	h.Write([]byte(protected + "." + payloadB64))
	r, s, err := ecdsa.Sign(rand.Reader, key, h.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("signing shortlived IP order: %w", err)
	}
	// JWS ECDSA signatures are the raw fixed-width R||S concatenation,
	// not the ASN.1 form x509 uses.
	sig := make([]byte, 2*keySize)
	r.FillBytes(sig[:keySize])
	s.FillBytes(sig[keySize:])

	return json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Protected: protected,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
}

// parseOrderResponse turns a 201 newOrder response into an acme.Order the
// rest of Issue can drive. The order URL comes from Location, as in
// x/crypto/acme's own responseOrder.
func parseOrderResponse(resp *http.Response, body []byte, ip string) (*acme.Order, error) {
	var v struct {
		Status      string    `json:"status"`
		Expires     time.Time `json:"expires"`
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
		Error          *struct {
			Type   string `json:"type"`
			Detail string `json:"detail"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, fmt.Errorf("shortlived IP order: invalid order response: %w", err)
	}
	order := &acme.Order{
		URI:         resp.Header.Get("Location"),
		Status:      v.Status,
		Expires:     v.Expires,
		AuthzURLs:   v.Authorizations,
		FinalizeURL: v.Finalize,
		CertURL:     v.Certificate,
	}
	for _, id := range v.Identifiers {
		order.Identifiers = append(order.Identifiers, acme.AuthzID{Type: id.Type, Value: id.Value})
	}
	if v.Error != nil {
		order.Error = &acme.Error{StatusCode: resp.StatusCode, ProblemType: v.Error.Type, Detail: v.Error.Detail}
	}
	if order.URI == "" || order.FinalizeURL == "" || len(order.AuthzURLs) == 0 {
		return nil, fmt.Errorf("shortlived IP order: malformed order response (location=%q finalize=%q authorizations=%d)",
			order.URI, order.FinalizeURL, len(order.AuthzURLs))
	}
	// The CA must echo the identifier we ordered; anything else means the
	// order in hand is not the one the challenge flow is about to prove.
	for _, id := range order.Identifiers {
		if id.Type != "ip" || id.Value != ip {
			return nil, fmt.Errorf("shortlived IP order: CA echoed identifier %s:%s, ordered ip:%s", id.Type, id.Value, ip)
		}
	}
	if order.Status == acme.StatusInvalid {
		return nil, &acme.OrderError{OrderURL: order.URI, Status: order.Status, Problem: order.Error}
	}
	return order, nil
}

// acmeProblem is an RFC 7807 problem document as ACME returns it
// (RFC 8555 §6.7), kept as an error so callers see the CA's own type and
// detail instead of a bare HTTP status.
type acmeProblem struct {
	StatusCode  int
	Type        string `json:"type"`
	Detail      string `json:"detail"`
	Subproblems []struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	} `json:"subproblems"`
}

func parseProblem(statusCode int, body []byte) *acmeProblem {
	p := &acmeProblem{StatusCode: statusCode}
	if err := json.Unmarshal(body, p); err != nil || (p.Type == "" && p.Detail == "") {
		p.Detail = strings.TrimSpace(string(body))
	}
	return p
}

func (p *acmeProblem) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s: %s", p.StatusCode, p.Type, p.Detail)
	for _, sub := range p.Subproblems {
		fmt.Fprintf(&b, "; %s: %s", sub.Type, sub.Detail)
	}
	return b.String()
}

func (p *acmeProblem) isBadNonce() bool {
	return strings.HasSuffix(strings.ToLower(p.Type), ":badnonce")
}

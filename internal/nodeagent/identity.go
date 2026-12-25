package nodeagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Node identity: the node generates its own Ed25519 key pair and a
// self-signed certificate (plus a CSR the central service may sign) on
// first start. No certificate or IP is configured by hand: the join code
// is the only thing an operator supplies, the public-key fingerprint is
// what the admin sees and approves in the panel, and every outbound
// join/heartbeat request is signed with the private key (and presents
// the certificate as a TLS client certificate). The private key never
// leaves the data directory (0600).

type nodeIdentity struct {
	privateKey  ed25519.PrivateKey
	publicKey   ed25519.PublicKey
	fingerprint string // SHA-256 of the public key, hex
	certPEM     []byte
	csrPEM      []byte
	certificate tls.Certificate
}

func (id *nodeIdentity) publicKeyHex() string { return hex.EncodeToString(id.publicKey) }

// sign produces the request signature the central service verifies
// against the public key registered at join:
//
//	Ed25519(timestamp + "." + path + "." + hex(sha256(body)))
func (id *nodeIdentity) sign(path string, body []byte, ts int64) string {
	sum := sha256.Sum256(body)
	msg := fmt.Sprintf("%d.%s.%s", ts, path, hex.EncodeToString(sum[:]))
	return hex.EncodeToString(ed25519.Sign(id.privateKey, []byte(msg)))
}

// loadOrCreateNodeIdentity loads <data_dir>/node-key.pem or generates a
// fresh key pair, self-signed certificate and CSR. The certificate is
// re-issued when missing or when the domain/IP it should name changed;
// an issued certificate delivered by the central service at approval
// (node-cert.pem written by storeIssuedCertificate) is kept as-is.
func loadOrCreateNodeIdentity(cfg *InstanceConfig, instanceID string) (*nodeIdentity, error) {
	keyPath := filepath.Join(cfg.DataDir, "node-key.pem")
	certPath := filepath.Join(cfg.DataDir, "node-cert.pem")
	csrPath := filepath.Join(cfg.DataDir, "node.csr.pem")

	var priv ed25519.PrivateKey
	if raw, err := readStateFileBounded(keyPath, 64<<10); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("node key file %s is not PEM; remove it to generate a new identity (the node will need re-approval)", keyPath)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse node key %s: %w", keyPath, err)
		}
		var ok bool
		priv, ok = parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("node key %s is not Ed25519", keyPath)
		}
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("node key %s has an invalid length", keyPath)
		}
		// Tighten permissions on a key an older/manual step left loose.
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("tighten node key permissions: %w", err)
		}
	} else if os.IsNotExist(err) {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		priv = generated
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := writeFileAtomic0600(keyPath, pemBytes); err != nil {
			return nil, fmt.Errorf("store node key: %w", err)
		}
	} else {
		return nil, fmt.Errorf("read node key: %w", err)
	}

	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	id := &nodeIdentity{
		privateKey:  priv,
		publicKey:   pub,
		fingerprint: hex.EncodeToString(sum[:]),
	}

	certPEM, err := readStateFileBounded(certPath, 64<<10)
	if err != nil || !certMatchesIdentity(certPEM, pub) {
		certPEM, err = selfSignedCertPEM(priv, cfg, instanceID)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("store node certificate: %w", err)
		}
	}
	id.certPEM = certPEM

	csrPEM, err := readStateFileBounded(csrPath, 64<<10)
	if err != nil || !csrMatchesIdentity(csrPEM, pub) {
		csrPEM, err = csrFor(priv, cfg, instanceID)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(csrPath, csrPEM, 0o644); err != nil {
			return nil, fmt.Errorf("store node CSR: %w", err)
		}
	}
	id.csrPEM = csrPEM

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load node certificate pair: %w", err)
	}
	id.certificate = cert
	return id, nil
}

func certMatchesIdentity(certPEM []byte, pub ed25519.PublicKey) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	now := time.Now()
	return ok && certPub.Equal(pub) &&
		now.After(cert.NotBefore.Add(-5*time.Minute)) && now.Before(cert.NotAfter)
}

// csrMatchesIdentity: a CSR left from a previous key must never be
// presented at join — the panel would approve a fingerprint that
// does not match the signing key.
func csrMatchesIdentity(csrPEM []byte, pub ed25519.PublicKey) bool {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return false
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return false
	}
	csrPub, ok := csr.PublicKey.(ed25519.PublicKey)
	return ok && csrPub.Equal(pub) && csr.CheckSignature() == nil
}

func certNames(cfg *InstanceConfig) (dnsNames []string, ips []net.IP) {
	seen := map[string]bool{}
	for _, name := range []string{cfg.Domain, detectHostname()} {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" && strings.Contains(name, ".") && net.ParseIP(name) == nil && !seen[name] {
			seen[name] = true
			dnsNames = append(dnsNames, name)
		}
	}
	for _, raw := range []string{cfg.BindIP, cfg.PublicIP} {
		if ip := net.ParseIP(raw); ip != nil {
			ips = append(ips, ip)
		}
	}
	return dnsNames, ips
}

func selfSignedCertPEM(priv ed25519.PrivateKey, cfg *InstanceConfig, instanceID string) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	dnsNames, ips := certNames(cfg)
	cn := cfg.Domain
	if cn == "" {
		cn = instanceID
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"RMD Node"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("create node certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func csrFor(priv ed25519.PrivateKey, cfg *InstanceConfig, instanceID string) ([]byte, error) {
	dnsNames, ips := certNames(cfg)
	cn := cfg.Domain
	if cn == "" {
		cn = instanceID
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: cn, Organization: []string{"RMD Node"}},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}, priv)
	if err != nil {
		return nil, fmt.Errorf("create node CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// storeIssuedCertificate persists a certificate the central service
// issued for the primary connection's key (single-panel shape).
func (a *Agent) storeIssuedCertificate(pemText string) error {
	return a.primary().storeIssuedCertificate(pemText)
}

// storeIssuedCertificate persists a certificate this connection's
// panel issued for its key at approval time, replacing the
// self-signed one in its own data dir. A certificate for a different
// key is refused.
func (c *panelConnection) storeIssuedCertificate(pemText string) error {
	if c.identity == nil || strings.TrimSpace(pemText) == "" {
		return nil
	}
	if !certMatchesIdentity([]byte(pemText), c.identity.publicKey) {
		return fmt.Errorf("issued node certificate does not match this node's key")
	}
	path := filepath.Join(c.cfg.DataDir, "node-cert.pem")
	if err := writeFileAtomic(path, []byte(pemText), 0o644); err != nil {
		return err
	}
	c.identity.certPEM = []byte(pemText)
	return nil
}

// detectHostname returns the machine hostname when it looks like an FQDN.
func detectHostname() string {
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// detectBindIP finds the IPv4 address this host would use outbound, with
// no manual configuration: the local address of a (packet-less) UDP dial
// toward a public resolver, falling back to the first up non-loopback
// interface address, public preferred over private.
func detectBindIP() (string, error) {
	if conn, err := net.Dial("udp", "1.1.1.1:53"); err == nil {
		addr := conn.LocalAddr().String()
		_ = conn.Close()
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return ip.String(), nil
			}
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("detect bind IP: %w (set bind_ip in the node config as an override)", err)
	}
	var private string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
				continue
			}
			if !ip.IsPrivate() {
				return ip.String(), nil
			}
			if private == "" {
				private = ip.String()
			}
		}
	}
	if private != "" {
		return private, nil
	}
	return "", fmt.Errorf("could not detect a bind IPv4 address on this host; set bind_ip in the node config as an override")
}

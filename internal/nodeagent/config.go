// Package nodeagent is the outbound-managed node mode of the
// WhitePrivateDns binary.
//
// A node process has NO management listener: it joins the panel with a
// one-time code and then heartbeats outbound over HTTPS to the panel
// address in its config (panel_url), receiving a versioned configuration
// snapshot in return. The only inbound listeners are the end-user service itself on
// the standard ports — DNS 53 (UDP+TCP), HTTP 80 and HTTPS/SNI 443, plus
// the historical game relay ports — bound to exactly one configured IP.
//
// Two shapes share this runtime:
//
//   - dedicated: one logical node/tenant on its own IP. Several instances
//     on one host each get their own config file, data directory, log file
//     and bind IP.
//   - gateway: several logical nodes/tenants share ONE IP and the standard
//     ports. Logical nodes never bind separately; a single gateway entry
//     routes each DNS query / SNI connection to a tenant by the client's
//     registered source IP, disambiguated by the queried domain or
//     SNI/Host destination when an address is registered under more than
//     one tenant. Users, plans, usage and enable/disable are per tenant.
//
// A gateway may also carry several panel connections (the panels array):
// each logical node sold to a different customer joins ONLY that
// customer's panel, with its own join code, instance_id, Ed25519 key,
// credential, applied config and tenants, while the shared ports are
// still bound exactly once by this one process. With no panels array the
// historical single-panel behaviour (panel_url + data_dir) is unchanged.
package nodeagent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Mode selects dedicated (one tenant, own IP) or gateway (many logical
// tenants behind one shared IP/port set).
type Mode string

const (
	ModeDedicated Mode = "dedicated"
	ModeGateway   Mode = "gateway"
)

// Standard end-user ports. Console/router DNS settings accept an address,
// not address:port, so a node on a random DNS port is unusable for the
// customers it exists for; the config refuses non-standard 53/80/443
// unless the operator explicitly marks the instance as a lab setup.
const (
	StandardDNSPort   = 53
	StandardHTTPPort  = 80
	StandardHTTPSPort = 443
	StandardDoTPort   = 853
	StandardDoHPort   = 8443
)

// InstanceConfig is the per-instance file the installer/operator writes.
// It carries the panel address (panel_url, shown in the panel's join
// instructions) but no credential: the join code arrives out of band
// once, and the long-lived credential the join returns is stored by the
// agent in a 0600 file inside DataDir.
type InstanceConfig struct {
	// InstanceID is this process's stable identity, sent at join so a
	// retried join (response lost after the code was consumed) can be
	// recognised server-side. Empty: generated once and persisted in
	// DataDir/identity.json. With Panels set each connection gets its
	// own instance_id (this value, when set, is only a prefix:
	// "<instance_id>-<panel name>"), persisted in its own data dir.
	InstanceID string `json:"instance_id,omitempty"`
	Mode       Mode   `json:"mode,omitempty"` // dedicated (default) | gateway
	// Name is a human label reported to the panel.
	Name string `json:"name,omitempty"`
	// PanelURL is the base address of the RMD panel this node joins
	// (https://…), exactly as shown in the panel's join instructions.
	// The RMD_PANEL_URL environment variable overrides it. Required:
	// the open-source binary embeds no panel address. Ignored when
	// Panels is set: each connection then carries its own panel_url,
	// and neither this field nor RMD_PANEL_URL may redirect another
	// customer's node to the first panel.
	PanelURL string `json:"panel_url,omitempty"`

	// Panels lists the independent panel connections this gateway
	// serves, one per customer/panel. Empty (the historical shape)
	// means one connection built from PanelURL/DataDir above.
	Panels []PanelConnectionConfig `json:"panels,omitempty"`

	// BindIP is the single IPv4 address every end-user listener binds.
	// Empty (the normal case) means the node detects it itself; set it
	// only as an override on a multi-IP host to pin this instance to one
	// address. It must be a specific address: 0.0.0.0 would collide with
	// sibling instances and serve tenants on addresses that are not
	// theirs.
	BindIP string `json:"bind_ip,omitempty"`
	// PublicIP is the address proxied DNS answers point at. Defaults to
	// BindIP; set it when BindIP is a private NAT address.
	PublicIP string `json:"public_ip,omitempty"`
	// SecondaryBindIP is an optional SECOND IPv4 address assigned
	// to this same host (round 22): plain DNS (UDP+TCP 53) also
	// binds there so panels can deliver a real Primary/Secondary
	// pair on every network instead of a duplicate or an empty
	// secondary. It must be a different specific address than
	// BindIP. Binding is best-effort: if the address is not
	// assigned to this host yet the primary keeps serving and
	// the secondary is simply not reported/advertised.
	SecondaryBindIP string `json:"secondary_bind_ip,omitempty"`
	// SecondaryPublicIP is the public form of SecondaryBindIP
	// (NAT). Defaults to SecondaryBindIP; setting only this
	// implies SecondaryBindIP = SecondaryPublicIP.
	SecondaryPublicIP string `json:"secondary_public_ip,omitempty"`
	// Domain is this node's/gateway's own hostname. Empty (normal) means
	// detect the machine FQDN, and the panel may assign/confirm
	// the domain at approval. Tenant domains arrive in the central
	// config.
	Domain string `json:"domain,omitempty"`

	// DataDir holds the credential, identity, applied-config cache,
	// status file and per-tenant databases. Relative paths resolve
	// against the config file's directory. Default: <configdir>/data.
	DataDir string `json:"data_dir,omitempty"`
	// LogFile receives the process log (also mirrored to stderr).
	// Default: <data_dir>/node.log.
	LogFile string `json:"log_file,omitempty"`
	// CredentialFile overrides where the join credential is stored.
	// Default: <data_dir>/node-credential.json (0600). Ignored with
	// Panels set: every connection stores its credential inside its
	// own data dir, never in a file shared with another panel.
	CredentialFile string `json:"credential_file,omitempty"`

	DNSPort   int `json:"dns_port,omitempty"`   // default 53
	HTTPPort  int `json:"http_port,omitempty"`  // default 80
	HTTPSPort int `json:"https_port,omitempty"` // default 443
	// Game relay ports; 0 in the file means "use the historical
	// default", a negative value disables that listener.
	GameChatTLSPort  int `json:"game_chat_tls_port,omitempty"`  // default 5223
	GameChatXMPPPort int `json:"game_chat_xmpp_port,omitempty"` // default 5222
	RiotRTMPort      int `json:"riot_rtm_port,omitempty"`       // default 2099
	RiotPatcherPort  int `json:"riot_patcher_port,omitempty"`   // default 8393

	// AllowNonstandardPorts permits dns/http/https ports other than
	// 53/80/443. Lab/testing only: end-user devices and routers cannot
	// be pointed at a non-standard DNS port.
	AllowNonstandardPorts bool `json:"allow_nonstandard_ports,omitempty"`
	// TransportsDisabled (--disable-extra-ports): DoT/DoH never
	// bind 853/8443, even after ACME issuance.
	TransportsDisabled bool `json:"transports_disabled,omitempty"`

	Upstreams []string `json:"upstreams,omitempty"`

	// HeartbeatIntervalSec is the outbound heartbeat cadence. The
	// central response may suggest a different value; both are clamped
	// to [5, 300] seconds. Default 30.
	HeartbeatIntervalSec int `json:"heartbeat_interval_sec,omitempty"`

	// CacheSize is the per-tenant DNS cache capacity. Default 20000
	// dedicated, 5000 per tenant in gateway mode.
	CacheSize int `json:"cache_size,omitempty"`
	// RateLimitQPS is the per-source DNS query cap per tenant.
	// 0 in the file = default 200; negative disables limiting.
	RateLimitQPS int `json:"rate_limit_qps,omitempty"`

	// TLS optionally enables DoT (853) and DoH (8443) on BindIP with a
	// certificate for Domain. In gateway mode this is one gateway
	// certificate for all tenants (routing stays by source IP);
	// per-tenant DoT hostnames are not part of this MVP.
	TLS *TLSConfig `json:"tls,omitempty"`

	// TLSCertError (round 31): why the manual TLS pair cannot
	// serve right now (expired / not yet valid / missing /
	// mismatched / incomplete), recorded at load instead of
	// failing it. An expired manual certificate used to make
	// LoadInstanceConfig fatal, which killed the whole node
	// (53/80/443 included) AND every repair path that loads
	// the config (ensure-firewall, apply-staged-update,
	// apply-reinstall-request) — the panel could not fix the
	// very node it needed to reach. Now plain DNS keeps
	// serving, DoT/DoH defer, and this reason is reported.
	// Path containment violations stay fatal (round 16): a
	// config pointing at another instance's key is tampering,
	// not an expired certificate.
	TLSCertError string `json:"-"`

	// configDir is where the file was loaded from (path resolution).
	configDir string
	// configPath is the file itself.
	configPath string
}

// PanelConnectionConfig is one panel connection of a multi-panel
// gateway: a logical node sold to one customer joins only this panel.
//
//	{"name":"alpha","panel_url":"https://panel-a.example.com",
//	 "data_dir":"panels/alpha","join_code_file":"panels/alpha.join"}
//
// Name namespaces the connection's tenants internally, so the same
// tenant_id arriving from two panels never collides. DataDir holds
// this connection's identity, Ed25519 key, credential, applied-config
// cache and tenant databases — never shared with another connection.
// JoinCodeFile holds this connection's one-time join code; it is read
// only for this panel and deleted after a successful join. Relative
// paths resolve against the config file's directory.
type PanelConnectionConfig struct {
	Name         string `json:"name"`
	PanelURL     string `json:"panel_url"`
	DataDir      string `json:"data_dir,omitempty"`
	JoinCodeFile string `json:"join_code_file,omitempty"`
}

type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	DoTPort  int    `json:"dot_port,omitempty"` // default 853
	DoHPort  int    `json:"doh_port,omitempty"` // default 8443
}

var instanceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// LoadInstanceConfig reads and validates one instance config file,
// applying defaults and resolving relative paths against the file's
// directory so several instances can sit side by side.
func LoadInstanceConfig(path string) (*InstanceConfig, error) {
	data, err := readStateFileBounded(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read node config: %w", err)
	}
	var cfg InstanceConfig
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse node config %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse node config %s: trailing data after config object", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	cfg.configPath = abs
	cfg.configDir = filepath.Dir(abs)
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// containedInInstance proves a config-supplied path stays inside
// this instance's own directory (the config file's directory,
// /opt/rmd-node-<name> in production). data_dir/join_code_file
// used to accept any absolute or ../ path: a tampered or copied
// config could point one customer's identity/credential/tenants
// (and the root installer's mkdir/write/scrub/rm of the join
// file) at another instance or anywhere on the host. Lexical
// containment is not enough: an existing symlink component that
// resolves outside the instance is rejected too, and the final
// component itself may not be a symlink.
// canonicalPath resolves the longest existing prefix of path
// (following symlinks) and reattaches the not-yet-existing
// tail lexically.
func canonicalPath(path string) string {
	clean := filepath.Clean(path)
	prefix := clean
	var rest []string
	for {
		if _, err := os.Lstat(prefix); err == nil {
			break
		}
		parent := filepath.Dir(prefix)
		if parent == prefix {
			break
		}
		rest = append([]string{filepath.Base(prefix)}, rest...)
		prefix = parent
	}
	resolved, err := filepath.EvalSymlinks(prefix)
	if err != nil {
		return clean
	}
	real := resolved
	for _, part := range rest {
		real = filepath.Join(real, part)
	}
	return real
}

// containedInInstance returns the canonical (symlink-resolved)
// form of path, which callers STORE and compare (round 11): an
// alias symlink inside the instance (data/alias -> panels/a)
// made panel B's data_dir lexically disjoint from panel A's
// while resolving inside it, defeating the multi-panel
// isolation overlap checks. Canonical storage makes every
// later comparison and use see the real directory.
func (c *InstanceConfig) containedInInstance(field, path string) (string, error) {
	if c.configDir == "" {
		return filepath.Clean(path), nil // hand-built config (tests)
	}
	// Canonicalize BOTH sides (round 10): resolving only the
	// base broke every install whose /opt (or any ancestor) is
	// a symlink -- base became /data/opt/rmd-node-x while the
	// config's own data_dir stayed /opt/rmd-node-x/data, and
	// the lexical Rel read as an escape. A planted symlink
	// component inside the instance still resolves outside
	// the canonical base and is rejected; the final component
	// itself may not be a symlink either.
	base := canonicalPath(c.configDir)
	clean := filepath.Clean(path)
	if info, err := os.Lstat(clean); err == nil &&
		info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("node config: %s %s is a symlink; refusing to follow it", field, path)
	}
	real := canonicalPath(clean)
	rel, err := filepath.Rel(base, real)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("node config: %s %s must stay inside the instance directory %s", field, path, c.configDir)
	}
	return real, nil
}

// Reserved instance infrastructure (round 16): containment alone
// let data_dir/join_code_file sit ON the instance's own machinery
// -- data_dir=certs (chmod/chown/scrub over node.key),
// data_dir=backups or bin (connection delete rm -rf'd the backups
// or the binary), join_code_file=certs/node.key (the join code
// overwrote, then deleted, the node key; node.key was not even in
// the sensitive-name list). A config path may live in a custom
// directory inside the instance, never in/on a reserved one.
var reservedInstanceDirs = []string{
	"bin", "certs", "backups", "logs", "run", "nodes",
}

var reservedInstanceFiles = []string{
	"node.json", "config.json",
	".rmd-node-instance", ".rmd-node-keep-data",
}

// checkReservedDirPath rejects a directory-valued config path
// (data_dir) that is, contains, or sits inside reserved
// infrastructure. path must already be canonical/contained.
func (c *InstanceConfig) checkReservedDirPath(field, path string) error {
	if c.configDir == "" {
		return nil // hand-built config (tests)
	}
	base := canonicalPath(c.configDir)
	if path == base {
		return fmt.Errorf("node config: %s %s is the instance root; it must be a dedicated directory inside %s", field, path, c.configDir)
	}
	for _, dir := range reservedInstanceDirs {
		reserved := filepath.Join(base, dir)
		if pathWithin(reserved, path) || pathWithin(path, reserved) {
			return fmt.Errorf("node config: %s %s collides with the reserved instance directory %s; use a dedicated directory (for example %s)", field, path, reserved, filepath.Join(base, "data"))
		}
	}
	for _, file := range reservedInstanceFiles {
		if path == filepath.Join(base, file) {
			return fmt.Errorf("node config: %s %s names a reserved instance file; use a dedicated directory", field, path)
		}
	}
	// data/panels is the parent of every connection's canonical
	// data dir: one connection (or the top level) owning it would
	// own every other connection's identity on delete/scrub.
	panelsParent := filepath.Join(base, "data", "panels")
	if path == panelsParent {
		return fmt.Errorf("node config: %s %s is the shared panels parent directory; each connection needs its own directory under it", field, path)
	}
	return nil
}

// checkReservedFilePath rejects a file-valued config path
// (join_code_file/log_file/credential_file/tls cert/key) that
// names reserved infrastructure. allowDirs names reserved
// directories this file kind legitimately lives in (log_file in
// logs/, the TLS pair in certs/).
func (c *InstanceConfig) checkReservedFilePath(field, path string, allowDirs ...string) error {
	if c.configDir == "" {
		return nil
	}
	base := canonicalPath(c.configDir)
	if path == base {
		return fmt.Errorf("node config: %s %s is the instance root; it must be a dedicated file inside %s", field, path, c.configDir)
	}
	for _, file := range reservedInstanceFiles {
		if path == filepath.Join(base, file) {
			return fmt.Errorf("node config: %s %s names a reserved instance file; use a dedicated file", field, path)
		}
	}
	for _, dir := range reservedInstanceDirs {
		allowed := false
		for _, allow := range allowDirs {
			if dir == allow {
				allowed = true
			}
		}
		if allowed {
			continue
		}
		reserved := filepath.Join(base, dir)
		if pathWithin(reserved, path) {
			return fmt.Errorf("node config: %s %s is inside the reserved instance directory %s; use a dedicated file outside it", field, path, reserved)
		}
	}
	if path == filepath.Join(base, "data") ||
		path == filepath.Join(base, "data", "panels") {
		return fmt.Errorf("node config: %s %s must be a file, not a shared data directory", field, path)
	}
	return nil
}

// pathWithin reports whether child is parent or inside it
// (both already cleaned absolute paths).
func pathWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (c *InstanceConfig) resolve(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.configDir, p)
}

func (c *InstanceConfig) applyDefaultsAndValidate() error {
	// RMD_PANEL_URL is a single-panel override. With a panels array it
	// must not redirect every customer's node to one panel, so it is
	// ignored there (each connection's panel_url is authoritative).
	if len(c.Panels) == 0 {
		if env := strings.TrimSpace(os.Getenv("RMD_PANEL_URL")); env != "" {
			c.PanelURL = env
		}
	}
	c.PanelURL = NormalizePanelOrigin(c.PanelURL)
	if c.Mode == "" {
		if len(c.Panels) > 0 {
			// Several panels behind one shared IP/port set is the
			// gateway shape by construction.
			c.Mode = ModeGateway
		} else {
			c.Mode = ModeDedicated
		}
	}
	if c.Mode != ModeDedicated && c.Mode != ModeGateway {
		return fmt.Errorf("node config: mode %q is not %q or %q", c.Mode, ModeDedicated, ModeGateway)
	}
	if c.InstanceID != "" && !instanceIDPattern.MatchString(c.InstanceID) {
		return fmt.Errorf("node config: instance_id %q must match %s", c.InstanceID, instanceIDPattern)
	}
	if strings.TrimSpace(c.BindIP) == "" {
		detected, err := detectBindIP()
		if err != nil {
			return err
		}
		c.BindIP = detected
	}
	bind := net.ParseIP(strings.TrimSpace(c.BindIP))
	if bind == nil || bind.To4() == nil {
		return fmt.Errorf("node config: bind_ip %q must be a specific IPv4 address (the DNS/SNI core answers with IPv4; IPv6-only nodes are not supported yet)", c.BindIP)
	}
	if bind.IsUnspecified() {
		return fmt.Errorf("node config: bind_ip must be one specific address, not %s — sibling instances on this host would collide and tenants would be served on addresses that are not theirs", c.BindIP)
	}
	c.BindIP = bind.String()
	if strings.TrimSpace(c.PublicIP) == "" {
		c.PublicIP = c.BindIP
	}
	pub := net.ParseIP(strings.TrimSpace(c.PublicIP))
	if pub == nil || pub.To4() == nil || pub.IsUnspecified() {
		return fmt.Errorf("node config: public_ip %q must be a specific IPv4 address", c.PublicIP)
	}
	c.PublicIP = pub.String()
	if strings.TrimSpace(c.SecondaryBindIP) == "" {
		c.SecondaryBindIP = strings.TrimSpace(c.SecondaryPublicIP)
	}
	if strings.TrimSpace(c.SecondaryPublicIP) == "" {
		c.SecondaryPublicIP = strings.TrimSpace(c.SecondaryBindIP)
	}
	if c.SecondaryBindIP != "" {
		secBind := net.ParseIP(c.SecondaryBindIP)
		if secBind == nil || secBind.To4() == nil || secBind.IsUnspecified() {
			return fmt.Errorf("node config: secondary_bind_ip %q must be a specific IPv4 address assigned to this same host", c.SecondaryBindIP)
		}
		c.SecondaryBindIP = secBind.String()
		secPub := net.ParseIP(c.SecondaryPublicIP)
		if secPub == nil || secPub.To4() == nil || secPub.IsUnspecified() {
			return fmt.Errorf("node config: secondary_public_ip %q must be a specific IPv4 address", c.SecondaryPublicIP)
		}
		c.SecondaryPublicIP = secPub.String()
		if c.SecondaryBindIP == c.BindIP || c.SecondaryPublicIP == c.PublicIP {
			return fmt.Errorf("node config: secondary address must differ from bind_ip/public_ip — a duplicate secondary is rejected by devices and networks")
		}
	}
	c.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Domain), "."))
	if c.Domain == "" {
		c.Domain = detectHostname()
	}

	if c.DNSPort == 0 {
		c.DNSPort = StandardDNSPort
	}
	if c.HTTPPort == 0 {
		c.HTTPPort = StandardHTTPPort
	}
	if c.HTTPSPort == 0 {
		c.HTTPSPort = StandardHTTPSPort
	}
	for name, p := range map[string]int{"dns_port": c.DNSPort, "http_port": c.HTTPPort, "https_port": c.HTTPSPort} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("node config: %s %d is not a valid port", name, p)
		}
	}
	if !c.AllowNonstandardPorts &&
		(c.DNSPort != StandardDNSPort || c.HTTPPort != StandardHTTPPort || c.HTTPSPort != StandardHTTPSPort) {
		return fmt.Errorf("node config: end-user ports must be the standard DNS %d, HTTP %d, HTTPS %d (got %d/%d/%d) — routers and consoles cannot use a random DNS port; set allow_nonstandard_ports only for a lab setup",
			StandardDNSPort, StandardHTTPPort, StandardHTTPSPort, c.DNSPort, c.HTTPPort, c.HTTPSPort)
	}
	gamePorts := []struct {
		name string
		dst  *int
		def  int
	}{
		{"game_chat_tls_port", &c.GameChatTLSPort, 5223},
		{"game_chat_xmpp_port", &c.GameChatXMPPPort, 5222},
		{"riot_rtm_port", &c.RiotRTMPort, 2099},
		{"riot_patcher_port", &c.RiotPatcherPort, 8393},
	}
	for _, gp := range gamePorts {
		if *gp.dst == 0 {
			*gp.dst = gp.def
		}
		if *gp.dst < 0 {
			*gp.dst = 0 // explicitly disabled
		}
		if *gp.dst > 65535 {
			return fmt.Errorf("node config: %s %d is not a valid port", gp.name, *gp.dst)
		}
	}
	// No two TCP listeners may claim the same port on the bind IP; DNS
	// TCP shares its port number with DNS UDP only.
	tcpPorts := map[int]string{}
	for name, p := range map[string]int{
		"dns_port (TCP)": c.DNSPort, "http_port": c.HTTPPort, "https_port": c.HTTPSPort,
		"game_chat_tls_port": c.GameChatTLSPort, "game_chat_xmpp_port": c.GameChatXMPPPort,
		"riot_rtm_port": c.RiotRTMPort, "riot_patcher_port": c.RiotPatcherPort,
	} {
		if p == 0 {
			continue
		}
		if other, dup := tcpPorts[p]; dup {
			return fmt.Errorf("node config: %s and %s both claim TCP %s:%d", other, name, c.BindIP, p)
		}
		tcpPorts[p] = name
	}

	if c.TLS != nil {
		if strings.TrimSpace(c.TLS.CertFile) == "" ||
			strings.TrimSpace(c.TLS.KeyFile) == "" {
			// Incomplete pair (round 31): defer transports,
			// never kill the node or the repair paths.
			c.TLSCertError = "گواهی دستی DoH/DoT ناقص است: tls.cert_file و tls.key_file هر دو لازم‌اند؛ DoT/DoH تا کامل‌شدن جفت گواهی متوقف است و DNS ساده ادامه دارد"
		} else {
			c.TLS.CertFile = filepath.Clean(c.resolve(strings.TrimSpace(c.TLS.CertFile)))
			c.TLS.KeyFile = filepath.Clean(c.resolve(strings.TrimSpace(c.TLS.KeyFile)))
			// Round 16: custom TLS paths had no containment at all --
			// a copied/tampered config pointed DoT/DoH at any key on
			// the host (another instance's, the panel's). The pair
			// must live inside this instance (certs/ is its home),
			// never in bin/backups/logs/run/nodes.
			for _, tlsPath := range []struct{ field, path string }{
				{"tls.cert_file", c.TLS.CertFile},
				{"tls.key_file", c.TLS.KeyFile},
			} {
				canonical, err := c.containedInInstance(tlsPath.field, tlsPath.path)
				if err != nil {
					return err
				}
				if err := c.checkReservedFilePath(tlsPath.field, canonical, "certs"); err != nil {
					return err
				}
				if tlsPath.field == "tls.cert_file" {
					c.TLS.CertFile = canonical
				} else {
					c.TLS.KeyFile = canonical
				}
			}
			if c.TLS.CertFile == c.TLS.KeyFile {
				c.TLSCertError = "گواهی دستی DoH/DoT ناقص است: tls.cert_file و tls.key_file نباید یک فایل باشند؛ DoT/DoH تا اصلاح جفت گواهی متوقف است و DNS ساده ادامه دارد"
			}
		}
		if c.TLSCertError == "" {
			// Validate the pair now, but defer — never fatal
			// (round 31, see TLSCertError). Round 16 expiry
			// honesty is kept: an expired pair is named and
			// DoT/DoH stay deferred, it just no longer takes
			// plain DNS and the repair paths down with it.
			pair, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
			switch {
			case err != nil:
				c.TLSCertError = fmt.Sprintf("گواهی دستی DoH/DoT خوانده نشد (%v)؛ DoT/DoH تا صدور/اصلاح گواهی معتبر متوقف است و DNS ساده ادامه دارد", err)
			case len(pair.Certificate) == 0:
				c.TLSCertError = "گواهی دستی DoH/DoT ناقص است: فایل گواهی هیچ certificate ندارد؛ DoT/DoH تا اصلاح جفت گواهی متوقف است و DNS ساده ادامه دارد"
			default:
				leaf, err := x509.ParseCertificate(pair.Certificate[0])
				now := time.Now()
				switch {
				case err != nil:
					c.TLSCertError = fmt.Sprintf("گواهی دستی DoH/DoT قابل خواندن نیست (%v)؛ DoT/DoH تا اصلاح جفت گواهی متوقف است و DNS ساده ادامه دارد", err)
				case !leaf.NotAfter.After(now):
					c.TLSCertError = fmt.Sprintf("گواهی دستی DoH/DoT در %s منقضی شده است (expired)؛ DoT/DoH تا صدور گواهی تازه متوقف است و DNS ساده ادامه دارد", leaf.NotAfter.UTC().Format(time.RFC3339))
				case leaf.NotBefore.After(now.Add(5 * time.Minute)):
					c.TLSCertError = fmt.Sprintf("گواهی دستی DoH/DoT هنوز معتبر نیست (not valid before %s)؛ DoT/DoH تا معتبرشدن آن متوقف است و DNS ساده ادامه دارد", leaf.NotBefore.UTC().Format(time.RFC3339))
				}
			}
		}
		if c.TLS.DoTPort == 0 {
			c.TLS.DoTPort = StandardDoTPort
		}
		if c.TLS.DoHPort == 0 {
			c.TLS.DoHPort = StandardDoHPort
		}
		if !c.AllowNonstandardPorts && (c.TLS.DoTPort != StandardDoTPort || c.TLS.DoHPort != StandardDoHPort) {
			return fmt.Errorf("node config: DoT/DoH ports must be the standard %d/%d (got %d/%d); set allow_nonstandard_ports only for a lab setup",
				StandardDoTPort, StandardDoHPort, c.TLS.DoTPort, c.TLS.DoHPort)
		}
		for name, p := range map[string]int{"tls.dot_port": c.TLS.DoTPort, "tls.doh_port": c.TLS.DoHPort} {
			if p < 1 || p > 65535 {
				return fmt.Errorf("node config: %s %d is not a valid port", name, p)
			}
			if other, dup := tcpPorts[p]; dup {
				return fmt.Errorf("node config: %s and %s both claim TCP %s:%d", other, name, c.BindIP, p)
			}
			tcpPorts[p] = name
		}
	}

	if len(c.Upstreams) == 0 {
		// Round 78: three provider-independent resolvers.
		// The old default carried both Cloudflare addresses
		// (1.1.1.1 and 1.0.0.1); the racer treats two suspect
		// votes as consensus (upstream/racer.go), so one
		// provider answering suspect twice settled the query
		// as if two independent resolvers had agreed.
		c.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	}
	for _, u := range c.Upstreams {
		host, port, err := net.SplitHostPort(strings.TrimSpace(u))
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("node config: upstream %q must be host:port", u)
		}
	}
	if c.HeartbeatIntervalSec == 0 {
		c.HeartbeatIntervalSec = 30
	}
	c.HeartbeatIntervalSec = clampHeartbeatSec(c.HeartbeatIntervalSec)
	if c.CacheSize == 0 {
		if c.Mode == ModeGateway {
			c.CacheSize = 5000
		} else {
			c.CacheSize = 20000
		}
	}
	if c.CacheSize < 0 {
		return fmt.Errorf("node config: cache_size must not be negative")
	}
	// Round 13: cap cache_size -- it sizes per-tenant RAM
	// caches, and an unbounded value (typo or tampered
	// config) could OOM the instance.
	if c.CacheSize > 200000 {
		c.CacheSize = 200000
	}
	if c.RateLimitQPS == 0 {
		c.RateLimitQPS = 200
	}

	if c.DataDir == "" {
		c.DataDir = filepath.Join(c.configDir, "data")
	} else {
		c.DataDir = filepath.Clean(c.resolve(strings.TrimSpace(c.DataDir)))
	}
	canonicalDataDir, err := c.containedInInstance("data_dir", c.DataDir)
	if err != nil {
		return err
	}
	c.DataDir = canonicalDataDir
	if err := c.checkReservedDirPath("data_dir", c.DataDir); err != nil {
		return err
	}
	if c.configDir != "" {
		panelsParent := filepath.Join(canonicalPath(c.configDir), "data", "panels")
		if pathWithin(panelsParent, c.DataDir) && c.DataDir != panelsParent {
			return fmt.Errorf("node config: data_dir %s is inside the shared panels directory %s, which belongs to panel connections; use a dedicated directory", c.DataDir, panelsParent)
		}
	}
	// Round 16: custom log_file/credential_file had no containment
	// either -- the agent appended/rotated the log and wrote the
	// join credential wherever a tampered config named, including
	// another instance or the panel install. Both must stay
	// inside this instance, off reserved infrastructure, and off
	// each other's and the config's files. logs/ is the log's
	// canonical home.
	if c.LogFile == "" {
		c.LogFile = filepath.Join(c.DataDir, "node.log")
	} else {
		canonical, err := c.containedInInstance("log_file",
			filepath.Clean(c.resolve(strings.TrimSpace(c.LogFile))))
		if err != nil {
			return err
		}
		c.LogFile = canonical
	}
	if err := c.checkReservedFilePath("log_file", c.LogFile, "logs"); err != nil {
		return err
	}
	if c.CredentialFile == "" {
		c.CredentialFile = filepath.Join(c.DataDir, "node-credential.json")
	} else {
		canonical, err := c.containedInInstance("credential_file",
			filepath.Clean(c.resolve(strings.TrimSpace(c.CredentialFile))))
		if err != nil {
			return err
		}
		c.CredentialFile = canonical
	}
	if err := c.checkReservedFilePath("credential_file", c.CredentialFile); err != nil {
		return err
	}
	if c.LogFile == c.CredentialFile {
		return fmt.Errorf("node config: log_file and credential_file must be different files")
	}
	for _, sensitive := range []struct{ field, path string }{
		{"log_file", c.LogFile}, {"credential_file", c.CredentialFile},
	} {
		if c.configPath != "" &&
			sensitive.path == canonicalPath(c.configPath) {
			return fmt.Errorf("node config: %s must not be the config file itself", sensitive.field)
		}
		if c.TLS != nil && (sensitive.path == c.TLS.CertFile ||
			sensitive.path == c.TLS.KeyFile) {
			return fmt.Errorf("node config: %s must not be the TLS cert/key file", sensitive.field)
		}
	}
	// A log or credential named like another state file would
	// append to / overwrite that state (status, identity, the
	// applied-config cache, a tenant database).
	stateNames := map[string]bool{
		"identity.json": true, "status.json": true,
		"applied-config.json": true, "update-staged.json": true,
		"update-applied.json": true, "update-failed.json": true,
		"usage.json": true, "data.db": true, "data.db-wal": true,
		"data.db-shm": true, "master.key": true,
		"node-key.pem": true, "node-cert.pem": true,
		"acme.crt": true, "acme.key": true, "acme-account.key": true,
		"rmd-node.update": true, "join-code": true,
	}
	if stateNames[filepath.Base(c.LogFile)] ||
		filepath.Base(c.LogFile) == "node-credential.json" ||
		filepath.Base(c.LogFile) == "credential.json" {
		return fmt.Errorf("node config: log_file %s names a node state file; use a dedicated log file", c.LogFile)
	}
	if stateNames[filepath.Base(c.CredentialFile)] ||
		filepath.Base(c.CredentialFile) == "node.log" {
		return fmt.Errorf("node config: credential_file %s names a node state file; use a dedicated credential file", c.CredentialFile)
	}
	return c.validatePanels()
}

// validatePanels resolves and checks the multi-panel connections. The
// isolation rules are enforced here, at load time, so a config that
// would mix two customers fails loudly instead of at runtime: unique
// names, unique data directories (identity/key/credential/applied
// config/tenants live there) and unique join-code files (one
// customer's one-time code can never be spent on another panel).
func (c *InstanceConfig) validatePanels() error {
	if len(c.Panels) == 0 {
		return nil
	}
	if len(c.Panels) > 64 {
		return fmt.Errorf("node config: panels has %d entries, limit is 64", len(c.Panels))
	}
	names := map[string]bool{}
	dataDirs := map[string]string{}
	joinFiles := map[string]string{}
	// Pass 1: names, URLs and ALL data dirs first (round 10).
	// The join-code checks below used to run inside this loop
	// against only the panels seen SO FAR, so a join_code_file
	// inside a LATER panel's data_dir passed validation and
	// one customer's code file lived in another's directory.
	for i := range c.Panels {
		p := &c.Panels[i]
		p.Name = strings.TrimSpace(p.Name)
		if !instanceIDPattern.MatchString(p.Name) {
			return fmt.Errorf("node config: panels[%d].name %q must match %s", i, p.Name, instanceIDPattern)
		}
		if names[p.Name] {
			return fmt.Errorf("node config: duplicate panel name %q in panels", p.Name)
		}
		names[p.Name] = true
		if c.InstanceID != "" && len(c.InstanceID)+1+len(p.Name) > 64 {
			return fmt.Errorf("node config: instance_id %q plus panel name %q exceeds 64 characters; shorten instance_id or drop it so each panel generates its own", c.InstanceID, p.Name)
		}
		p.PanelURL = NormalizePanelOrigin(p.PanelURL)
		if err := validateBaseURL(p.PanelURL); err != nil {
			return fmt.Errorf("node config: panel %q: %w", p.Name, err)
		}
		if strings.TrimSpace(p.DataDir) == "" {
			p.DataDir = filepath.Join(c.DataDir, "panels", p.Name)
		} else {
			p.DataDir = c.resolve(strings.TrimSpace(p.DataDir))
		}
		p.DataDir = filepath.Clean(p.DataDir)
		canonicalDir, err := c.containedInInstance(
			fmt.Sprintf("panels[%d].data_dir", i), p.DataDir)
		if err != nil {
			return err
		}
		p.DataDir = canonicalDir
		if err := c.checkReservedDirPath(
			fmt.Sprintf("panels[%d].data_dir", i), p.DataDir); err != nil {
			return err
		}
		// A connection dir owning the instance log/credential/TLS
		// pair would take them with it on delete/scrub (round 16).
		for _, owned := range []string{c.LogFile, c.CredentialFile} {
			if owned != "" && pathWithin(p.DataDir, owned) {
				return fmt.Errorf("node config: panel %q data_dir %s contains the instance file %s; each connection needs its own directory", p.Name, p.DataDir, owned)
			}
		}
		if c.TLS != nil && (pathWithin(p.DataDir, c.TLS.CertFile) ||
			pathWithin(p.DataDir, c.TLS.KeyFile)) {
			return fmt.Errorf("node config: panel %q data_dir %s contains the instance TLS pair; each connection needs its own directory", p.Name, p.DataDir)
		}
		if p.DataDir == c.DataDir || pathWithin(p.DataDir, c.DataDir) {
			return fmt.Errorf("node config: panel %q data_dir %s collides with the instance data_dir %s", p.Name, p.DataDir, c.DataDir)
		}
		for otherDir, other := range dataDirs {
			if pathWithin(otherDir, p.DataDir) ||
				pathWithin(p.DataDir, otherDir) {
				return fmt.Errorf("node config: panels %q and %q share data_dir (overlapping %s and %s) — each panel connection needs its own identity, credential and tenants", other, p.Name, otherDir, p.DataDir)
			}
		}
		dataDirs[p.DataDir] = p.Name
	}
	// Pass 2: join-code files against every panel's data dir
	// and against the instance's own sensitive files. The file
	// is read once and then DELETED/scrubbed by the agent and
	// the root installer, so pointing it at the config, the
	// binary, a credential/identity/key/database or a staged
	// update destroys that file (round 10).
	sensitiveNames := map[string]bool{
		"node.json": true, "node-credential.json": true,
		"credential.json": true, "identity.json": true,
		"master.key": true, "data.db": true,
		"data.db-wal": true, "data.db-shm": true,
		"status.json": true, "applied-config.json": true,
		"update-staged.json": true, "update-applied.json": true,
		"update-failed.json": true, "rmd-node.update": true,
		"acme-account.key": true, "node-key.pem": true,
		"node.key": true, "node.crt": true, "config.json": true,
		"node.log": true, "acme.crt": true, "acme.key": true,
		"key.pem": true, ".rmd-node-instance": true,
		".rmd-node-keep-data": true, "usage.json": true,
	}
	for i := range c.Panels {
		p := &c.Panels[i]
		if strings.TrimSpace(p.JoinCodeFile) == "" {
			continue
		}
		p.JoinCodeFile = filepath.Clean(c.resolve(strings.TrimSpace(p.JoinCodeFile)))
		canonicalJoin, err := c.containedInInstance(
			fmt.Sprintf("panels[%d].join_code_file", i),
			p.JoinCodeFile)
		if err != nil {
			return err
		}
		p.JoinCodeFile = canonicalJoin
		if err := c.checkReservedFilePath(
			fmt.Sprintf("panels[%d].join_code_file", i),
			p.JoinCodeFile); err != nil {
			return err
		}
		if sensitiveNames[filepath.Base(p.JoinCodeFile)] {
			return fmt.Errorf("node config: panel %q join_code_file %s names a sensitive instance file; the join file is deleted after use, so it must be a dedicated file", p.Name, p.JoinCodeFile)
		}
		sensitivePaths := []string{c.configPath, c.LogFile, c.CredentialFile}
		if c.TLS != nil {
			sensitivePaths = append(sensitivePaths,
				c.TLS.CertFile, c.TLS.KeyFile)
		}
		for _, sensitive := range sensitivePaths {
			if sensitive != "" &&
				p.JoinCodeFile == canonicalPath(sensitive) {
				return fmt.Errorf("node config: panel %q join_code_file must not be %s", p.Name, sensitive)
			}
		}
		if c.configDir != "" {
			binDir := canonicalPath(filepath.Join(c.configDir, "bin"))
			if pathWithin(binDir, p.JoinCodeFile) {
				return fmt.Errorf("node config: panel %q join_code_file %s is inside the instance binary directory", p.Name, p.JoinCodeFile)
			}
			if p.JoinCodeFile == canonicalPath(c.configDir) ||
				p.JoinCodeFile == c.DataDir {
				return fmt.Errorf("node config: panel %q join_code_file must be a file, not a directory", p.Name)
			}
		}
		for otherDir, other := range dataDirs {
			if other != p.Name && pathWithin(otherDir, p.JoinCodeFile) {
				return fmt.Errorf("node config: panel %q join_code_file %s is inside panel %q data_dir", p.Name, p.JoinCodeFile, other)
			}
		}
		if other, dup := joinFiles[p.JoinCodeFile]; dup {
			return fmt.Errorf("node config: panels %q and %q share join_code_file %s — a one-time join code belongs to exactly one panel", other, p.Name, p.JoinCodeFile)
		}
		joinFiles[p.JoinCodeFile] = p.Name
	}
	return nil
}

// MultiPanel reports whether this instance serves several independent
// panel connections behind the shared gateway ports.
func (c *InstanceConfig) MultiPanel() bool { return len(c.Panels) > 0 }

func clampHeartbeatSec(sec int) int {
	if sec < 5 {
		return 5
	}
	if sec > 300 {
		return 300
	}
	return sec
}

// HeartbeatInterval is the configured cadence as a duration.
func (c *InstanceConfig) HeartbeatInterval() time.Duration {
	return time.Duration(c.HeartbeatIntervalSec) * time.Second
}

// BindSpec is one socket the instance will own.
type BindSpec struct {
	Network string // "udp" | "tcp"
	Addr    string // ip:port
	What    string // human label for errors
}

// BindSpecs lists every mandatory inbound socket, all on BindIP.
// The optional secondary plain-DNS bind (SecondaryBindIP) is
// deliberately not here: it is best-effort (see dns.Server
// extra bind hosts) so a not-yet-assigned second address never
// blocks the primary node from starting.
// Management has no entry here by design: it is outbound only.
func (c *InstanceConfig) BindSpecs() []BindSpec {
	specs := []BindSpec{
		{"udp", net.JoinHostPort(c.BindIP, itoa(c.DNSPort)), "DNS UDP"},
		{"tcp", net.JoinHostPort(c.BindIP, itoa(c.DNSPort)), "DNS TCP"},
		{"tcp", net.JoinHostPort(c.BindIP, itoa(c.HTTPPort)), "HTTP/SNI"},
		{"tcp", net.JoinHostPort(c.BindIP, itoa(c.HTTPSPort)), "HTTPS/SNI"},
	}
	for _, gp := range []struct {
		port int
		what string
	}{
		{c.GameChatTLSPort, "game chat TLS"},
		{c.GameChatXMPPPort, "game chat XMPP"},
		{c.RiotRTMPort, "Riot RTM"},
		{c.RiotPatcherPort, "Riot patcher"},
	} {
		if gp.port > 0 {
			specs = append(specs, BindSpec{"tcp", net.JoinHostPort(c.BindIP, itoa(gp.port)), gp.what})
		}
	}
	// Round 23: --disable-extra-ports must not preflight (and
	// crash-loop on) 853/8443 it will never bind.
	if c.TLS != nil && !c.TransportsDisabled && c.TLSCertError == "" {
		if c.TLS.DoTPort > 0 {
			specs = append(specs, BindSpec{"tcp", net.JoinHostPort(c.BindIP, itoa(c.TLS.DoTPort)), "DoT"})
		}
		if c.TLS.DoHPort > 0 {
			specs = append(specs, BindSpec{"tcp", net.JoinHostPort(c.BindIP, itoa(c.TLS.DoHPort)), "DoH"})
		}
	}
	return specs
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

// PreflightBinds proves every configured socket can be bound on BindIP
// right now, before the agent joins, heartbeats or announces itself.
// The probe sockets are closed again; the real listeners re-bind under
// StartStrict, which reports the same class of error if a race is lost
// between probe and start. A conflict — another instance or service on
// the same IP/port — is a clear startup error, never a half-started node.
func (c *InstanceConfig) PreflightBinds() error {
	var closers []func() error
	closeAll := func() {
		for _, fn := range closers {
			_ = fn()
		}
	}
	for _, spec := range c.BindSpecs() {
		if spec.Network == "udp" {
			pc, err := net.ListenPacket("udp", spec.Addr)
			if err != nil {
				closeAll()
				return fmt.Errorf("bind conflict: cannot bind %s %s: %w (another instance or service already owns this IP/port; logical gateway tenants must share one gateway process, not bind separately)", spec.What, spec.Addr, err)
			}
			closers = append(closers, pc.Close)
			continue
		}
		ln, err := net.Listen("tcp", spec.Addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("bind conflict: cannot bind %s %s: %w (another instance or service already owns this IP/port; logical gateway tenants must share one gateway process, not bind separately)", spec.What, spec.Addr, err)
		}
		closers = append(closers, ln.Close)
	}
	closeAll()
	return nil
}

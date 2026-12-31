package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"whiteprivatedns/internal/version"
)

// UpdateDirective is a panel-pushed node update: download the binary
// over HTTPS, verify SHA-256, stage it in the data dir. Applying is
// done by the per-instance systemd path watcher running a
// root-owned installer helper, which swaps the
// binary, health-checks the service and rolls back on failure — the
// running agent never replaces itself mid-flight and the installer
// does not need to be run by hand.
type UpdateDirective struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	// IssuedAt identifies this issuance: a directive the node
	// already rolled back is refused, but an admin re-issuing the
	// same version later (new IssuedAt) is a deliberate retry.
	IssuedAt int64 `json:"issued_at,omitempty"`
}

type stagedUpdate struct {
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
	StagedAt int64  `json:"staged_at"`
	IssuedAt int64  `json:"issued_at,omitempty"`
}

func (c *InstanceConfig) stagedUpdateBinary() string {
	return filepath.Join(c.DataDir, "rmd-node.update")
}

func (c *InstanceConfig) stagedUpdateMeta() string {
	return filepath.Join(c.DataDir, "update-staged.json")
}

func (c *InstanceConfig) appliedUpdateMeta() string {
	return filepath.Join(c.DataDir, "update-applied.json")
}

// failedUpdateMeta records the issuance that failed health and was
// rolled back, so the same directive is never staged again (the
// panel also clears it, but the node must not depend on that).
func (c *InstanceConfig) failedUpdateMeta() string {
	return filepath.Join(c.DataDir, "update-failed.json")
}

func (c *InstanceConfig) recordFailedUpdate(meta stagedUpdate) error {
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.failedUpdateMeta(), raw, 0o644)
}

// runningVersion is the version of this process; anti-downgrade is
// measured against it, not only against a previously applied
// update record (a fresh install has no record). Var for tests.
var runningVersion = func() string { return version.Get().Version }

// officialUpdatePrefix is the ONLY download source a panel-pushed
// update may use. The node usually belongs to a node seller while
// the panel belongs to their customer: a SHA-256 supplied by that
// same panel proves download integrity, never authorship, so an
// arbitrary HTTPS URL would be remote code execution on the
// seller's server. Pinning to the official release assets means a
// directive can only ever install a published RMD binary.
// (A var so tests can point it at a local TLS server.)
// updateTransport is a test seam for the staged-download client.
var updateTransport http.RoundTripper

var officialUpdatePrefix = "https://github.com/RMDxRambod/RMD-Panel/releases/download/"

func validateUpdateURL(raw, wantVersion string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("update URL must be an official RMD release asset")
	}
	if !strings.HasPrefix(raw, officialUpdatePrefix) {
		return fmt.Errorf("update URL must be an official RMD release asset")
	}
	// Bind URL to directive: tag segment must be exactly this
	// version and asset exactly this architecture. Otherwise a
	// panel could label an old/wrong-arch binary as a new release.
	rest := strings.TrimPrefix(raw, officialUpdatePrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return fmt.Errorf("update URL must be an official RMD release asset")
	}
	tag := strings.TrimPrefix(strings.TrimSpace(wantVersion), "v")
	if parts[0] != "v"+tag {
		return fmt.Errorf("update URL tag %q does not match version %q", parts[0], wantVersion)
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return fmt.Errorf("node updates unsupported on architecture %s", runtime.GOARCH)
	}
	if parts[1] != "rmd-panel-linux-"+runtime.GOARCH {
		return fmt.Errorf("update asset %q is not for architecture %s", parts[1], runtime.GOARCH)
	}
	_ = path.Base
	return nil
}

// parseUpdateVersion parses v1.2.3 / 1.2.3 (optionally with a
// prerelease suffix, round 29) into comparable core parts.
func parseUpdateVersion(v string) ([3]int, bool) {
	core, _, ok := parseUpdateVersionFull(v)
	return core, ok
}

// parseUpdateVersionFull parses a semver-ish release version:
// v1.2.3, 1.2.3-beta.1, 1.2.3-rc.2+build. Build metadata is
// accepted and ignored for precedence, as semver requires.
func parseUpdateVersionFull(v string) ([3]int, []string, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		if i == len(v)-1 {
			return out, nil, false
		}
		v = v[:i]
	}
	var pre []string
	if i := strings.IndexByte(v, '-'); i >= 0 {
		pre = strings.Split(v[i+1:], ".")
		v = v[:i]
		for _, id := range pre {
			if id == "" {
				return out, nil, false
			}
			for _, r := range id {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
					return out, nil, false
				}
			}
		}
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, nil, false
	}
	for i, p := range parts {
		if p == "" {
			return out, nil, false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return out, nil, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, nil, false
		}
		out[i] = n
	}
	return out, pre, true
}

// updateVersionNewer is strict semver precedence (round 29
// prerelease): 1.2.3-beta.1 < 1.2.3-beta.2 < 1.2.3-rc.1 <
// 1.2.3, so anti-downgrade refuses a prerelease over its
// release and allows the release over its prerelease.
// Numeric prerelease identifiers compare numerically and
// rank below alphanumeric ones; a shorter identifier list
// ranks below a longer one it prefixes.
func updateVersionNewer(candidate, applied string) bool {
	c, cPre, okC := parseUpdateVersionFull(candidate)
	a, aPre, okA := parseUpdateVersionFull(applied)
	if !okC || !okA {
		return false
	}
	for i := 0; i < 3; i++ {
		if c[i] != a[i] {
			return c[i] > a[i]
		}
	}
	switch {
	case len(cPre) == 0 && len(aPre) == 0:
		return false
	case len(cPre) == 0:
		return true // release > prerelease
	case len(aPre) == 0:
		return false
	}
	for i := 0; i < len(cPre) && i < len(aPre); i++ {
		if cPre[i] == aPre[i] {
			continue
		}
		cNum, cErr := strconv.Atoi(cPre[i])
		aNum, aErr := strconv.Atoi(aPre[i])
		switch {
		case cErr == nil && aErr == nil:
			return cNum > aNum
		case cErr == nil:
			return false // numeric < alphanumeric
		case aErr == nil:
			return true
		default:
			return cPre[i] > aPre[i]
		}
	}
	return len(cPre) > len(aPre)
}

// updateGate is the per-agent update-staging single-flight:
// exactly one download runs and at most one directive waits —
// the LATEST. Two panels alternating directives used to queue
// an unbounded line of goroutines behind updateMu, each
// downloading a full binary in turn; now a newer directive
// cancels the in-flight download and replaces any pending one.
type updateGate struct {
	mu      sync.Mutex
	running bool
	// runningVersion is the version of the in-flight download;
	// a lower directive from another panel must not cancel it
	// (round 21 multi-panel coordination).
	runningVersion string
	pending        *UpdateDirective
	cancel         context.CancelFunc
}

var updateGates sync.Map // *Agent -> *updateGate

func updateGateFor(a *Agent) *updateGate {
	gate, _ := updateGates.LoadOrStore(a, &updateGate{})
	return gate.(*updateGate)
}

func updateDirectiveKey(d *UpdateDirective) string {
	return d.Version + "|" + strings.ToLower(d.SHA256) + "|" +
		strconv.FormatInt(d.IssuedAt, 10)
}

// maybeStageUpdate downloads+verifies a directive once per
// version+checksum. It runs in the background so a slow download
// never delays heartbeat/config application.
func (a *Agent) maybeStageUpdate(d *UpdateDirective) {
	if d == nil || d.Version == "" || d.URL == "" || d.SHA256 == "" {
		return
	}
	key := updateDirectiveKey(d)
	gate := updateGateFor(a)
	gate.mu.Lock()
	// Round 21: monotonic across panels. A directive older than
	// the in-flight or pending one (another panel still pushing
	// last week's release) never cancels or replaces it; equal
	// version is a deliberate re-issue and may retry.
	for _, other := range []string{gate.runningVersion, func() string {
		if gate.pending != nil {
			return gate.pending.Version
		}
		return ""
	}()} {
		if other != "" && updateVersionNewer(other, d.Version) {
			gate.mu.Unlock()
			log.Printf("[Node] ignoring update %s: newer update %s already in flight", d.Version, other)
			return
		}
	}
	a.mu.Lock()
	if a.updateKey == key {
		a.mu.Unlock()
		gate.mu.Unlock()
		return
	}
	a.updateKey = key
	a.updateStatus = "downloading " + d.Version
	a.mu.Unlock()
	// Latest wins: replace any pending directive and cancel the
	// in-flight download of a superseded one.
	cp := *d
	gate.pending = &cp
	cancel := gate.cancel
	running := gate.running
	if !running {
		gate.running = true
	}
	gate.mu.Unlock()
	if running {
		if cancel != nil {
			cancel()
		}
		return
	}
	go a.updateWorker(gate)
}

// updateWorker drains the gate: one staging at a time, always
// the latest pending directive, until none is left.
func (a *Agent) updateWorker(gate *updateGate) {
	for {
		gate.mu.Lock()
		d := gate.pending
		gate.pending = nil
		if d == nil {
			gate.running = false
			gate.cancel = nil
			gate.runningVersion = ""
			gate.mu.Unlock()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(),
			10*time.Minute)
		gate.cancel = cancel
		gate.runningVersion = d.Version
		gate.mu.Unlock()

		status, err := a.stageUpdate(ctx, d)
		cancel()

		gate.mu.Lock()
		superseded := gate.pending != nil
		gate.mu.Unlock()
		a.mu.Lock()
		switch {
		case superseded:
			// A newer directive already replaced this one; its
			// status/key own the report, not this outcome.
		case err != nil:
			a.updateStatus = "failed: " + err.Error()
			if isTerminalUpdateError(err) {
				// Deterministic refusal (bad URL/version/SHA):
				// retrying the same issuance every heartbeat only
				// re-logs the same failure. Keep the key so this
				// issuance runs once; a re-issue may retry.
			} else {
				// Allow a later heartbeat to retry the same directive.
				a.updateKey = ""
			}
			log.Printf("[Node] update staging failed: %v", err)
		default:
			if strings.HasPrefix(status, "already on ") {
				// Neutral terminal: the node is already at/past
				// the target, so there is nothing to report.
				// Storing it left a stale already-on status in
				// every later heartbeat for the panel to keep
				// as current health. The key stays, so the same
				// issuance is not re-validated each heartbeat.
				a.updateStatus = ""
			} else {
				a.updateStatus = status
			}
			log.Printf("[Node] update %s", status)
		}
		a.mu.Unlock()
		a.writeStatus()
	}
}

// isTerminalUpdateError reports deterministic directive defects
// that no retry of the same issuance can fix. A checksum
// mismatch is one: the downloaded official asset does not match
// the directive's SHA-256, so re-downloading the same issuance
// on every heartbeat only repeats the same mismatch (round 22).
// A re-issue (new IssuedAt, corrected checksum) may retry.
func isTerminalUpdateError(err error) bool {
	msg := err.Error()
	for _, frag := range []string{
		"is not a release version", "sha256 malformed",
		"update URL", "untrusted", "downgrade refused",
		"checksum mismatch",
		"not an ELF binary", "not an executable binary",
		"architecture mismatch",
	} {
		if strings.Contains(msg, frag) {
			return true
		}
	}
	return false
}

func (a *Agent) stageUpdate(ctx context.Context,
	d *UpdateDirective) (string, error) {
	// One staging at a time: two directives racing would interleave
	// the staged binary and its metadata.
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	// Validate the directive itself before any state shortcut
	// (round 22): version, then checksum shape, then the
	// official-asset URL bound to that version. The old order
	// validated the URL against an unparsed version and let
	// the already-on/rolled-back shortcuts mask a malformed
	// checksum as a neutral success.
	if _, ok := parseUpdateVersion(d.Version); !ok {
		return "", fmt.Errorf("update version %q is not a release version", d.Version)
	}
	want := strings.ToLower(strings.TrimSpace(d.SHA256))
	if len(want) != 64 {
		return "", fmt.Errorf("update sha256 malformed")
	}
	if _, err := hex.DecodeString(want); err != nil {
		return "", fmt.Errorf("update sha256 malformed")
	}
	if err := validateUpdateURL(d.URL, d.Version); err != nil {
		return "", err
	}
	// Anti-downgrade vs the RUNNING binary first (fresh installs
	// have no applied record to compare with).
	if rv := runningVersion(); rv != "" {
		if _, ok := parseUpdateVersion(rv); ok && !updateVersionNewer(d.Version, rv) {
			// Already at/past the target (updated via another
			// panel or reinstall): neutral, terminal, no failure
			// note for the panel to keep as current health.
			return "already on " + rv, nil
		}
	}
	// Anti-downgrade: once an update has been applied, a panel may
	// only push a strictly newer release.
	if raw, err := readStateFileBounded(a.cfg.appliedUpdateMeta(), 64<<10); err == nil {
		var applied stagedUpdate
		if err := json.Unmarshal(raw, &applied); err != nil {
			// Corrupt applied-state may hide the anti-downgrade
			// record: refuse staging until it is repaired.
			return "", fmt.Errorf("applied update state is corrupt and was preserved; refusing to stage: %w", err)
		}
		if applied.Version != "" && !updateVersionNewer(d.Version, applied.Version) {
			return "already on " + applied.Version, nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read applied update state: %w", err)
	}
	if raw, err := readStateFileBounded(a.cfg.failedUpdateMeta(), 64<<10); err == nil {
		var failed stagedUpdate
		if err := json.Unmarshal(raw, &failed); err != nil {
			// Corrupt failed-state may hide the rolled-back
			// issuance: refuse rather than loop install/fail.
			return "", fmt.Errorf("failed update state is corrupt and was preserved; refusing to stage: %w", err)
		}
		if failed.Version == d.Version && failed.SHA256 == want &&
			failed.IssuedAt == d.IssuedAt {
			// This exact issuance already failed and rolled
			// back. Report it (the panel clears the directive)
			// instead of downloading and failing again.
			return "failed-rolled-back:" + d.Version, nil
		}
	} else if !os.IsNotExist(err) {
		// Oversized/non-regular/unreadable failed-state may
		// hide the rolled-back issuance; refuse to stage.
		return "", fmt.Errorf("read failed update state: %w", err)
	}
	// Already staged and intact: nothing to download again.
	// The binary checksum alone decides (round 11): when the
	// metadata write failed after a successful download, the
	// old meta-matching check re-downloaded the whole binary
	// on every heartbeat. A verified staged binary just gets
	// its metadata rewritten -- but ONLY when the metadata on
	// disk does not already describe this exact issuance
	// (round 12). Rewriting it on every heartbeat reset
	// StagedAt, so the applier's 7-day expiry never fired for
	// a directive the helper kept failing to apply, and every
	// rewrite woke the root helper through the .path watcher.
	// An unchanged meta file is left byte- and mtime-identical;
	// a missing/corrupt/mismatched one (or a fresh issuance,
	// new IssuedAt) is written once with a fresh StagedAt.
	if sum, err := fileSHA256(a.cfg.stagedUpdateBinary()); err == nil &&
		sum == want {
		if raw, rerr := readStateFileBounded(a.cfg.stagedUpdateMeta(), 64<<10); rerr == nil {
			var existing stagedUpdate
			if json.Unmarshal(raw, &existing) == nil &&
				existing.Version == d.Version &&
				strings.EqualFold(existing.SHA256, want) &&
				existing.IssuedAt == d.IssuedAt &&
				existing.StagedAt > 0 &&
				existing.StagedAt <= time.Now().Unix()+3600 {
				return "staged " + d.Version +
					" (auto-apply watcher will install it)", nil
			}
		}
		// Publish under the applier's lock (round 13):
		// rewriting meta while the root applier is mid-
		// apply interleaved the two issuances.
		release, err := acquireApplyLock(a.cfg.DataDir, time.Now())
		if err != nil {
			return "", fmt.Errorf(
				"staged update apply in progress; staging deferred: %w", err)
		}
		meta, _ := json.Marshal(stagedUpdate{
			Version: d.Version, SHA256: want,
			StagedAt: time.Now().Unix(), IssuedAt: d.IssuedAt})
		err = writeFileAtomic(a.cfg.stagedUpdateMeta(), meta, 0o644)
		release()
		if err != nil {
			return "", err
		}
		return "staged " + d.Version +
			" (auto-apply watcher will install it)", nil
	}
	client := &http.Client{Timeout: 10 * time.Minute,
		Transport: updateTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many update redirects")
			}
			// GitHub release downloads redirect to its asset CDN;
			// nowhere else may a redirect lead.
			// Round 58: host allowlist alone allowed an
			// https->http downgrade redirect.
			if req.URL.Scheme == "https" {
				switch req.URL.Host {
				case "github.com", "release-assets.githubusercontent.com",
					"objects.githubusercontent.com":
					return nil
				}
			}
			// Test servers (officialUpdatePrefix overridden) are
			// same-host by construction.
			if strings.HasPrefix(officialUpdatePrefix, "https://"+req.URL.Host+"/") {
				return nil
			}
			return fmt.Errorf("update redirect to untrusted host %s", req.URL.Host)
		}}
	partial, err := a.downloadUpdateBinary(ctx, client, d.URL, want)
	if err != nil {
		return "", err
	}
	// Publish (rename binary + write meta) atomically
	// against the applier (round 13): the applier holds
	// this lock for its whole run, so it can never read
	// one issuance's meta with another's binary, and a
	// staging that lands mid-apply defers to the next
	// heartbeat instead of being silently lost.
	release, err := acquireApplyLock(a.cfg.DataDir, time.Now())
	if err != nil {
		return "", fmt.Errorf(
			"staged update apply in progress; staging deferred: %w", err)
	}
	defer release()
	if err := os.Rename(partial, a.cfg.stagedUpdateBinary()); err != nil {
		return "", err
	}
	if err := syncDir(a.cfg.DataDir); err != nil {
		return "", err
	}
	meta, _ := json.Marshal(stagedUpdate{
		Version: d.Version, SHA256: want,
		StagedAt: time.Now().Unix(), IssuedAt: d.IssuedAt})
	if err := writeFileAtomic(a.cfg.stagedUpdateMeta(), meta,
		0o644); err != nil {
		return "", err
	}
	return "staged " + d.Version +
		" (auto-apply watcher will install it)", nil
}

// updateRetryBase is the first download retry delay (doubled
// per attempt, jittered). A var so tests do not sleep.
var updateRetryBase = 2 * time.Second

// freeDiskBytesFn is a test seam over freeDiskBytes.
var freeDiskBytesFn = freeDiskBytes

const (
	maxUpdateBinaryBytes = 256 << 20
	updateDiskMargin     = 16 << 20
	updateDownloadTries  = 4
)

// downloadUpdateBinary fetches the staged binary with retry,
// resume and a disk pre-check (round 10). The old single-shot
// download restarted from byte zero on the next heartbeat with
// no backoff or jitter (a fleet on a flaky link re-downloaded
// 20MB in lockstep), never resumed a partial body, and
// discovered a full disk only mid-write. Partial bytes live in
// a checksum-keyed .part file: a retry (this call or a later
// heartbeat) sends Range and appends; a checksum mismatch or
// oversize body deletes the partial, a network failure keeps it.
// downloadUpdateBinary returns the verified partial path;
// publishing it is the caller's job under the apply lock.
func (a *Agent) downloadUpdateBinary(ctx context.Context,
	client *http.Client, url, want string) (string, error) {
	if err := os.MkdirAll(a.cfg.DataDir, 0o700); err != nil {
		return "", err
	}
	// Disk pre-check before any byte moves: staging needs the
	// binary plus margin, or the node fills its disk mid-write.
	if free := freeDiskBytesFn(a.cfg.DataDir); free >= 0 &&
		free < updateDiskMargin {
		return "", fmt.Errorf(
			"download: not enough free disk space to stage update (%d bytes free)", free)
	}
	partial := filepath.Join(a.cfg.DataDir,
		"rmd-node.update.part-"+want[:16])
	// Drop partials of superseded directives.
	if entries, err := os.ReadDir(a.cfg.DataDir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, "rmd-node.update.part-") &&
				filepath.Join(a.cfg.DataDir, name) != partial {
				_ = os.Remove(filepath.Join(a.cfg.DataDir, name))
			}
		}
	}
	var lastErr error
	for attempt := 0; attempt < updateDownloadTries; attempt++ {
		if attempt > 0 {
			backoff := updateRetryBase << (attempt - 1)
			backoff = time.Duration(float64(backoff) *
				(0.8 + 0.4*randFloat()))
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(backoff):
			}
		}
		done, retryable, err := a.downloadUpdateOnce(
			ctx, client, url, want, partial)
		if done {
			return partial, nil
		}
		lastErr = err
		if !retryable {
			return "", err
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	return "", lastErr
}

// isDiskFull reports ENOSPC anywhere in the error chain:
// retrying it only re-fills the disk, and keeping the partial
// keeps the disk full (round 11).
func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}

// downloadUpdateOnce is one attempt. done=true means the staged
// binary is in place and verified.
func (a *Agent) downloadUpdateOnce(ctx context.Context,
	client *http.Client, url, want, partial string) (bool, bool, error) {
	var have int64
	if info, err := os.Lstat(partial); err == nil {
		if info.Mode()&os.ModeSymlink != 0 ||
			info.Size() > maxUpdateBinaryBytes {
			_ = os.Remove(partial)
		} else {
			have = info.Size()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, false, err
	}
	req.Header.Set("User-Agent", "RMD-Node-Update")
	if have > 0 {
		req.Header.Set("Range",
			fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, true, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		have = 0 // server ignored Range: restart from zero
	case resp.StatusCode == http.StatusPartialContent && have > 0:
		// Verify the range actually starts where we asked.
		var start int64 = -1
		if cr := resp.Header.Get("Content-Range"); cr != "" {
			_, _ = fmt.Sscanf(cr, "bytes %d-", &start)
		}
		if start != have {
			_ = os.Remove(partial)
			return false, true, fmt.Errorf(
				"download: resume range mismatch (have %d, server sent %d)", have, start)
		}
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && have > 0:
		// Partial may already be the whole binary.
		if sum, err := fileSHA256(partial); err == nil && sum == want {
			return a.finishStagedDownload(partial, want)
		}
		_ = os.Remove(partial)
		return false, true, fmt.Errorf(
			"download: partial update discarded (range not satisfiable)")
	case resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode >= 500:
		// Round 62: 403 is GitHub's secondary rate limit on
		// shared egress, not a deterministic refusal.
		return false, true, fmt.Errorf("download HTTP %d", resp.StatusCode)
	default:
		return false, false, fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxUpdateBinaryBytes {
		_ = os.Remove(partial)
		return false, false, fmt.Errorf("update binary too large")
	}
	// Disk pre-check with the real remaining size when known.
	if resp.ContentLength >= 0 {
		if free := freeDiskBytesFn(a.cfg.DataDir); free >= 0 &&
			free < resp.ContentLength+updateDiskMargin {
			return false, false, fmt.Errorf(
				"download: not enough free disk space to stage update (need about %d bytes, have %d)",
				resp.ContentLength+updateDiskMargin, free)
		}
	}
	flags := os.O_CREATE | os.O_WRONLY
	if have > 0 {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(partial, flags, 0o600)
	if err != nil {
		if isDiskFull(err) {
			_ = os.Remove(partial)
		}
		return false, false, err
	}
	// 256MB hard cap: a node binary is ~20MB; anything bigger is
	// not our update and must not fill the disk. Chunked
	// bodies (no Content-Length) get a streaming disk guard
	// (round 11): the old pre-check only demanded 16MB free,
	// then a chunked body could write up to the 256MB cap
	// and fill the disk. Copy in chunks and abort -- deleting
	// the partial, non-retryable -- before free space drops
	// under the margin.
	written, copyErr := a.copyUpdateBody(f, resp.Body, have)
	if copyErr == nil && resp.ContentLength >= 0 &&
		written != resp.ContentLength {
		copyErr = io.ErrUnexpectedEOF
	}
	if copyErr != nil {
		_ = f.Close()
		if isDiskFull(copyErr) {
			_ = os.Remove(partial)
			return false, false, fmt.Errorf(
				"download: not enough free disk space to stage update: %w", copyErr)
		}
		return false, true, fmt.Errorf("download: %w", copyErr)
	}
	if have+written > maxUpdateBinaryBytes {
		_ = f.Close()
		_ = os.Remove(partial)
		return false, false, fmt.Errorf("update binary too large")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		if isDiskFull(err) {
			_ = os.Remove(partial)
			return false, false, err
		}
		return false, true, err
	}
	if err := f.Close(); err != nil {
		if isDiskFull(err) {
			_ = os.Remove(partial)
			return false, false, err
		}
		return false, true, err
	}
	if written == 0 {
		// Zero-byte lane: keep a resumable partial, drop an
		// empty one, and retry either way.
		if have == 0 {
			_ = os.Remove(partial)
		}
		return false, true, fmt.Errorf(
			"download: zero-byte body (have %d)", have)
	}
	if resp.ContentLength < 0 && have+written < 1<<20 {
		// Round 62: a zero/short body with no
		// Content-Length (chunked/clean-cut lane) reached
		// the checksum check and died non-retryable after
		// one attempt. The node binary is ~20MB; anything
		// this small is a cut lane, so retry it.
		_ = os.Remove(partial)
		return false, true, fmt.Errorf(
			"download: short body (%d bytes)", have+written)
	}
	return a.finishStagedDownload(partial, want)
}

// copyUpdateBody streams the body to the partial file with
// the size cap and the free-disk guard checked per chunk.
func (a *Agent) copyUpdateBody(f *os.File, body io.Reader, have int64) (int64, error) {
	limited := io.LimitReader(body, maxUpdateBinaryBytes-have+1)
	buf := make([]byte, 1<<20)
	var written int64
	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			if free := freeDiskBytesFn(a.cfg.DataDir); free >= 0 &&
				free < int64(n)+updateDiskMargin {
				return written, fmt.Errorf(
					"only %d bytes free: %w", free, syscall.ENOSPC)
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return written, err
			}
			written += int64(n)
		}
		if readErr == io.EOF {
			return written, nil
		}
		if readErr != nil {
			return written, readErr
		}
	}
}

// finishStagedDownload verifies checksum+ELF of the
// partial. It does NOT rename it into place: publishing
// happens in stageUpdate under the apply lock (round 13).
func (a *Agent) finishStagedDownload(partial, want string) (bool, bool, error) {
	got, err := fileSHA256(partial)
	if err != nil {
		return false, true, err
	}
	if got != want {
		_ = os.Remove(partial)
		return false, false, fmt.Errorf(
			"checksum mismatch (got %s, want %s); staged update discarded",
			got[:12], want[:12])
	}
	if err := checkELFArch(partial); err != nil {
		_ = os.Remove(partial)
		return false, false, err
	}
	if err := os.Chmod(partial, 0o755); err != nil {
		return false, false, err
	}
	return true, false, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// heartbeatWait is the delay before the next heartbeat: the panel
// interval normally, exponential backoff with jitter on failures,
// and a fast poll while pending approval so approval lands quickly.
func heartbeatWait(interval time.Duration, failures int,
	pending bool, jitter func() float64) time.Duration {
	if pending && failures == 0 {
		if interval > 5*time.Second {
			return 5 * time.Second
		}
		return interval
	}
	wait := interval
	if failures > 0 {
		shift := failures
		if shift > 3 {
			shift = 3
		}
		wait = interval << shift
		// Round 31: cap the failure wait (was 5m). Round 65:
		// 90s was still too much -- the wait plus the next
		// attempt's own 20s timeout exceeded the panel's
		// 120s online window (flap offline/online live) and
		// delayed config/IP delivery by minutes. 30s cap:
		// 30 + 20 timeout stays well inside the window and a
		// registered IP lands within one short cycle.
		if wait > 30*time.Second {
			wait = 30 * time.Second
		}
		// Round 70: no interval floor on failure -- with a
		// 300s configured interval the floor undid the cap
		// and the first failure already left the panel's
		// 120s online window.
	}
	if jitter != nil {
		// Downward-only jitter (round 65): upward jitter pushed
		// the wait past the panel online window; spreading a
		// reconnecting fleet only needs the downward side.
		wait = time.Duration(float64(wait) *
			(0.8 + 0.2*jitter()))
	}
	if wait < time.Second {
		wait = time.Second
	}
	return wait
}

// randFloat returns [0,1) from crypto/rand for heartbeat jitter.
func randFloat() float64 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	return float64(uint16(b[0])<<8|uint16(b[1])) / 65536.0
}

// rotateLogFile moves an oversized log to <path>.1 (one generation;
// the installer/systemd journal keeps the rest of the history).
// Round 9: a failed rename (path.1 is a directory, permission,
// cross-device) used to be ignored and the log then grew
// unbounded; fall back to truncating in place so the cap holds.
func rotateLogFile(path string, maxBytes int64) {
	info, err := os.Stat(path)
	if err != nil || info.Size() < maxBytes {
		return
	}
	if err := os.Rename(path, path+".1"); err == nil {
		return
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0o600); err == nil {
		_ = f.Truncate(0)
		_ = f.Close()
	}
}

// rotatingWriter caps the node log file: at maxBytes it rotates to
// <path>.1 and starts fresh, so a chatty node cannot fill the disk.
type rotatingWriter struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	maxBytes int64
	written  int64
	closed   bool
	// retryAt bounds rotation retries after a failure that even
	// truncation could not fix: writes are discarded (never
	// appended unbounded) until then.
	retryAt time.Time
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return len(p), nil // discard after close; never resurrect
	}
	if w.file == nil {
		// Round 10: rename succeeded but opening the fresh log
		// failed, leaving file==nil -- and every later write
		// was discarded forever, a dead log until restart.
		// Retry the open once the backoff passes.
		if time.Now().Before(w.retryAt) {
			return len(p), nil
		}
		f, err := os.OpenFile(w.path,
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			w.retryAt = time.Now().Add(time.Minute)
			return len(p), nil
		}
		w.file = f
		w.written = 0
		if info, err := f.Stat(); err == nil {
			w.written = info.Size()
		}
	}
	if w.written == 0 {
		if info, err := w.file.Stat(); err == nil {
			w.written = info.Size()
		}
	}
	if w.written+int64(len(p)) > w.maxBytes {
		if !w.rotateLocked() {
			// Rotation and truncation both failed: discard
			// rather than grow past the cap, retry later.
			return len(p), nil
		}
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	return n, err
}

// rotateLocked moves the current log to <path>.1 and opens a
// fresh one. On rename failure it truncates the current file
// in place (round 9: ignoring the rename error reopened the
// same oversized file with written=0 and it grew unbounded,
// close/reopen on every write). False only when neither worked.
func (w *rotatingWriter) rotateLocked() bool {
	if time.Now().Before(w.retryAt) {
		return false
	}
	_ = w.file.Close()
	w.file = nil
	if err := os.Rename(w.path, w.path+".1"); err != nil {
		// Truncate fallback keeps the cap.
		f, oerr := os.OpenFile(w.path,
			os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if oerr != nil {
			w.retryAt = time.Now().Add(time.Minute)
			// Reopen append so a later retry can truncate;
			// writes are discarded until retryAt.
			w.file, _ = os.OpenFile(w.path,
				os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			return false
		}
		w.file = f
		w.written = 0
		return true
	}
	f, err := os.OpenFile(w.path,
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		// Rename worked, fresh open failed (round 10): put the
		// rotated file back and reopen it so logging continues
		// (discarded until retryAt, then rotation retries)
		// instead of a nil handle swallowing writes forever.
		w.retryAt = time.Now().Add(time.Minute)
		if rerr := os.Rename(w.path+".1", w.path); rerr == nil {
			if bf, berr := os.OpenFile(w.path,
				os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); berr == nil {
				w.file = bf
				w.written = 0
				if info, serr := bf.Stat(); serr == nil {
					w.written = info.Size()
				}
			}
		}
		return false
	}
	w.file = f
	w.written = 0
	return true
}

// Close closes the CURRENT log handle (after any rotations —
// round 9: closeLog used to close the original handle while
// the writer's post-rotation handle leaked and kept writing).
func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// checkELFArch verifies staged bytes are an ELF for this arch, so
// a mislabelled asset fails at staging, not at exec after swap.
func checkELFArch(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("staged update is not an executable binary")
	}
	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return fmt.Errorf("staged update is not an ELF binary")
	}
	machine := uint16(hdr[18]) | uint16(hdr[19])<<8
	want := map[string]uint16{"amd64": 62, "arm64": 183}[runtime.GOARCH]
	if want == 0 || machine != want {
		return fmt.Errorf("staged update architecture mismatch (ELF machine %d, want %s)", machine, runtime.GOARCH)
	}
	return nil
}

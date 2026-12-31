// Package update finds newer GitHub releases and starts the installed updater.
//
// It never replaces files itself. Applying an update downloads the release's
// scripts/update.sh, verifies it against the release's checksums.txt, and hands
// it to systemd-run so it outlives the service it is about to stop. update.sh
// already owns backup, health check and rollback.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultRepository is where releases are published. It is fixed in the
// binary: the self-updater must never be pointable at another repository
// from the environment or config.
const DefaultRepository = "RMDxRambod/RMD-Panel"

// Exec timeouts (vars for tests).
var (
	systemctlTimeout = 5 * time.Second
	runTimeout       = 30 * time.Second
	// Round 53: download budget/retry (vars for tests). The
	// metadata client's 30s http.Client.Timeout is a TOTAL
	// budget (connect+headers+body); it used to govern the
	// installer-script download too, so a slow-but-alive
	// GitHub lane died mid-body with no retry/resume while
	// curl on the same host succeeded. Downloads now get
	// per-phase transport timeouts, a generous overall
	// context, retries and Range resume.
	downloadBudget    = 5 * time.Minute
	downloadAttempts  = 4
	downloadRetryBase = time.Second
	// Round 58: a hung body (headers arrived, then no byte
	// ever again) used to burn the whole downloadBudget in
	// one ReadAll under the overall context; when the budget
	// finally expired ctx.Err() suppressed every retry. The
	// stall watchdog aborts an attempt that delivers no fresh
	// byte for this long, so the retry/Range-resume path gets
	// its chance while budget remains. Slow-but-alive lanes
	// only need one chunk per window.
	downloadStallTimeout = 20 * time.Second
	// Round 58: Retry-After on 429/503 is honoured (seconds
	// or HTTP-date) but capped: a hostile/broken mirror must
	// not park the updater past a sane wait, and the overall
	// budget still bounds the total.
	downloadRetryAfterCap = 60 * time.Second
	metadataTimeout       = 30 * time.Second
	downloadDialTimeout   = 15 * time.Second
)

const (
	maxAPIBody    = 2 << 20
	maxScriptSize = 1 << 20 // round 29: installer outgrew 256KiB
	maxNotes      = 4000
	// The real install layout (install-rmd-panel.sh): binary and
	// service are rmd-panel under /opt/rmd-panel. The old
	// /opt/whiteprivatedns path meant self-update could never
	// apply on a real install.
	installedBin = "/opt/rmd-panel/rmd-panel"
	installedDir = "/opt/rmd-panel"
	binaryName   = "rmd-panel"
	serviceName  = "rmd-panel"
	updateUnit   = "rmd-panel-update"

	// updateRequestName is the one-shot request file the non-root
	// daemon drops for the root-owned update helper (installed by
	// install-rmd-panel.sh): a systemd .path unit watches it and
	// the helper downloads + checksum-verifies the official
	// installer for the requested tag and runs it as root. The
	// daemon itself never runs as root.
	updateRequestName = ".update-request.json"
	// helperPathUnit/helperServiceUnit are the root helper's
	// systemd units; helperScript is the root-owned script the
	// service runs. All three must exist AND the path unit must
	// be enabled+active before the daemon trusts the helper: a
	// leftover unit file with a disabled watcher or a deleted
	// script would swallow update requests forever.
	helperPathUnit    = "/etc/systemd/system/rmd-panel-update.path"
	helperServiceUnit = "/etc/systemd/system/rmd-panel-update.service"
	helperScript      = "/etc/rmd-panel/apply-update.sh"

	// operationWindow bounds how long a recorded operation blocks
	// a new one: helper TimeoutStartSec (3600s, round 18 worst-
	// case accounting) plus its TimeoutStopSec rollback tail
	// (900s) plus margin. Past it the operation is dead
	// (killed/power cut) and the guard recovers instead of
	// wedging updates forever.
	operationWindow = 80 * time.Minute
	// claimWindow bounds how long a request file may sit
	// unclaimed while the helper service is not running before
	// it is treated as lost (watcher dead) and recovered.
	claimWindow = 3 * time.Minute
)

// Same shapes update.sh enforces, so a value accepted here is never rejected there.
var (
	tagRe  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$`)
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// ErrInProgress is returned when an update is already running.
var ErrInProgress = errors.New("an update is already in progress")

// Status is the result of the last check, safe to serve to the dashboard.
type Status struct {
	Current   string    `json:"current"`
	Latest    string    `json:"latest"`
	Available bool      `json:"available"`
	URL       string    `json:"url,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

// Checker polls GitHub for releases newer than the running version.
type Checker struct {
	repo    string
	current string

	// Overridable for tests.
	dir          string
	apiBase      string
	downloadBase string
	client       *http.Client
	// downloadClient fetches release assets (sums + installer
	// script): no total Client.Timeout, per-phase transport
	// timeouts instead (round 53). Nil falls back to client
	// (tests that inject one client for everything).
	downloadClient *http.Client
	run            func(name string, args ...string) error
	// systemctlOut runs a read-only systemctl query (is-enabled /
	// is-active) for helper detection; separate from run so tests
	// can forbid systemd-run while still answering queries.
	systemctlOut func(args ...string) (string, error)
	canApply     func() string
	helperUnit   string
	helperSvc    string
	helperExec   string
	euid         func() int
	executable   func() (string, error)

	mu   sync.Mutex
	last Status
	// Round 48: applying is a plain in-process single-flight
	// for the duration of the Apply call itself. The old
	// applyingSince 10-minute window kept answering
	// ErrInProgress (and InProgress()=true) long after the
	// operation guard had been cleared by the helper/
	// MarkHealthy -- a false "already in progress" for up to
	// 10 minutes after the operation really ended. Once Apply
	// returns, the persisted guard alone decides.
	applying        bool
	applyingTag     string
	applyingStarted time.Time
}

// updateRedirectPolicy is the shared redirect allowlist for
// metadata and download clients (round 52/53).
func updateRedirectPolicy(req *http.Request, via []*http.Request) error {
	// Host allowlist like the node updater -- this downloads
	// a script run as root, so an https redirect anywhere is
	// not good enough.
	switch req.URL.Hostname() {
	case "github.com", "api.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com":
	default:
		return errors.New("update: refusing redirect off the GitHub allowlist")
	}
	if req.URL.Scheme != "https" || len(via) > 5 {
		return errors.New("update: refusing non-HTTPS or excessive redirect")
	}
	return nil
}

// New returns a Checker. repo is "owner/name"; current is the running tag such
// as "v2.2.0-beta.5".
func New(repo, current string) (*Checker, error) {
	if !repoRe.MatchString(repo) {
		return nil, fmt.Errorf("update: invalid repository %q", repo)
	}
	c := &Checker{
		repo:         repo,
		current:      current,
		apiBase:      "https://api.github.com",
		downloadBase: "https://github.com/" + repo + "/releases/download",
		client: &http.Client{
			Timeout:       metadataTimeout,
			CheckRedirect: updateRedirectPolicy,
		},
		downloadClient: &http.Client{
			// No Timeout: that is a total connect+body
			// budget and killed slow downloads mid-body
			// (round 53). Dial/TLS/header phases are
			// bounded individually; the body is bounded
			// by the caller's overall context in get().
			Transport: &http.Transport{
				// Round 55: a custom DialContext silently
				// disables HTTP/2 in Go; metadata (h2)
				// worked while downloads (h1) stalled.
				ForceAttemptHTTP2: true,
				// Round 60: proxy-only egress hosts: metadata used
				// ProxyFromEnvironment but downloads bypassed it.
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout: downloadDialTimeout,
				}).DialContext,
				TLSHandshakeTimeout:   downloadDialTimeout,
				ResponseHeaderTimeout: metadataTimeout,
				ExpectContinueTimeout: time.Second,
			},
			CheckRedirect: updateRedirectPolicy,
		},
		// Bounded exec (round 11): helperServiceRunning is
		// called under the operation flock, and a hung
		// systemctl (D-Bus wedged) held that flock forever,
		// wedging every later update/rollback. Read-only
		// queries get seconds; systemd-run only launches a
		// unit and must also return promptly.
		run: func(name string, args ...string) error {
			ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			// A killed wrapper whose child keeps the pipes
			// open must not stretch the wait past the timeout.
			cmd.WaitDelay = time.Second
			return cmd.Run()
		},
		systemctlOut: func(args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, "systemctl", args...)
			cmd.WaitDelay = time.Second
			out, err := cmd.Output()
			return strings.TrimSpace(string(out)), err
		},
		helperUnit: helperPathUnit,
		helperSvc:  helperServiceUnit,
		helperExec: helperScript,
		euid:       os.Geteuid,
		executable: os.Executable,
	}
	c.canApply = c.applyBlocker
	c.last = Status{Current: current}
	return c, nil
}

// Status returns the last check result without touching the network.
func (c *Checker) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// CanApply returns "" when this install can update itself, else the reason.
func (c *Checker) CanApply() string { return c.canApply() }

// Check queries GitHub and stores the result. On failure the previous result is
// kept and the error is recorded alongside it.
func (c *Checker) Check(ctx context.Context) (Status, error) {
	rel, err := c.latest(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last.CheckedAt = time.Now()
	if err != nil {
		c.last.Error = "Could not check for updates"
		return c.last, err
	}
	c.last.Error = ""
	c.last.Latest = rel.Tag
	c.last.URL = rel.URL
	c.last.Notes = rel.Notes
	c.last.Available = Newer(rel.Tag, c.current)
	return c.last, nil
}

// Run checks now and then every interval until ctx ends.
func (c *Checker) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		func() {
			defer func() { _ = recover() }()
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			_, _ = c.Check(cctx)
			cancel()
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type release struct {
	Tag, URL, Notes string
}

func (c *Checker) latest(ctx context.Context) (release, error) {
	// Round 13: paginate. Only the first 30 releases were
	// read, so once 30 newer (pre)releases existed the
	// newest stable fell off the page and updates silently
	// stopped being offered. Up to 10 pages of 100.
	_, curPre := parse(c.current)
	allowPre := len(curPre) > 0
	// Round 52: direct latest/download asset FIRST for stable
	// installs (host-panel parity since round 50). The API is
	// rate-limited per shared IP and paginated serially; it is
	// only the fallback now. Prerelease installs still need
	// the API to see prereleases.
	if !allowPre {
		if fb, ferr := c.latestViaVersionAsset(ctx); ferr == nil {
			return fb, nil
		}
	}
	var best release
	for page := 1; page <= 10; page++ {
		rels, err := c.releasesPage(ctx, page)
		if err != nil {
			if best.Tag != "" {
				break
			}
			// Round 33: api.github.com rate-limits per IP
			// (60/h unauthenticated, shared on shared
			// hosting) and a 403 read as "no update" for
			// days. The direct latest/download asset has
			// no API rate limit; discover the version
			// there. Applying still verifies checksums.
			if fb, ferr := c.latestViaVersionAsset(ctx); ferr == nil {
				return fb, nil
			}
			return release{}, err
		}
		for _, r := range rels {
			if r.Draft || !tagRe.MatchString(r.Tag) ||
				(r.Prerelease && !allowPre) {
				continue
			}
			if best.Tag == "" || Newer(r.Tag, best.Tag) {
				best = release{Tag: r.Tag, URL: r.HTMLURL,
					Notes: r.Body}
			}
		}
		if len(rels) < 100 {
			break
		}
	}
	if best.Tag == "" {
		return release{}, errors.New("update: no usable release found")
	}
	if len(best.Notes) > maxNotes {
		best.Notes = best.Notes[:maxNotes]
	}
	// The link is shown to the operator; only trust the expected host.
	// Round 54: host-only check let a foreign repo link
	// (rmd-net) through; require the official repo path.
	if u, err := url.Parse(best.URL); err != nil || u.Scheme != "https" || u.Host != "github.com" || !strings.HasPrefix(u.Path, "/"+c.repo+"/releases/") {
		best.URL = "https://github.com/" + c.repo + "/releases/tag/" + best.Tag
	}
	return best, nil
}

type githubRelease struct {
	Tag        string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Body       string `json:"body"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// latestViaVersionAsset reads panel-version.json from the
// latest release download path (round 33 fallback).
func (c *Checker) latestViaVersionAsset(ctx context.Context) (release, error) {
	base := strings.TrimSuffix(c.downloadBase, "/download")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		base+"/latest/download/panel-version.json", nil)
	if err != nil {
		return release{}, err
	}
	req.Header.Set("User-Agent", "WhitePrivateDns-update-check")
	resp, err := c.client.Do(req)
	if err != nil {
		return release{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return release{}, fmt.Errorf("update: version asset answered %s", resp.Status)
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return release{}, err
	}
	tag := "v" + strings.TrimPrefix(strings.TrimSpace(info.Version), "v")
	if !tagRe.MatchString(tag) {
		return release{}, errors.New("update: bad version asset")
	}
	return release{Tag: tag,
		URL: "https://github.com/" + c.repo + "/releases/tag/" + tag}, nil
}

func (c *Checker) releasesPage(ctx context.Context,
	page int) ([]githubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/repos/%s/releases?per_page=100&page=%d",
			c.apiBase, c.repo, page), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "WhitePrivateDns-update-check")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update: GitHub answered %s", resp.Status)
	}
	var rels []githubRelease
	if err := json.NewDecoder(
		io.LimitReader(resp.Body, maxAPIBody)).Decode(&rels); err != nil {
		return nil, err
	}
	return rels, nil
}

// Apply starts the updater for tag, which must be the latest known newer release.
// It returns as soon as the updater is running under systemd; the service
// restarts shortly afterwards, so callers must not wait for the result.
func (c *Checker) Apply(ctx context.Context, tag string) error {
	if reason := c.canApply(); reason != "" {
		return errors.New(reason)
	}
	st := c.Status()
	if !st.Available || tag != st.Latest || !tagRe.MatchString(tag) {
		return errors.New("update: requested version is not the available update")
	}
	c.mu.Lock()
	if c.applying {
		c.mu.Unlock()
		if op, active := c.operationActive(time.Now()); active {
			return inProgressError(op, time.Now())
		}
		return fmt.Errorf(
			"%w: another apply is starting in this process",
			ErrInProgress)
	}
	c.applying = true
	c.applyingTag = tag
	c.applyingStarted = time.Now()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.applying = false
		c.applyingTag = ""
		c.applyingStarted = time.Time{}
		c.mu.Unlock()
	}()
	// Cross-process guard: the operation state file blocks a
	// second Apply/Rollback/snapshot from any process (including
	// this daemon after its restart) until the operation really
	// ends — helper/installer completion, MarkHealthy, or the
	// operationWindow expiry. The old 10-minute in-memory window
	// expired mid-operation (helper timeout is 3600s + stop tail) and a
	// second update could interleave with the first.
	op, err := c.acquireOperationHandle("update", tag, PhasePreparing)
	if err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			op.Release()
		}
	}()

	// Keep the previous binary for panel rollback. A snapshot
	// failure must abort BEFORE anything changes: proceeding
	// without a rollback copy while claiming one exists is how
	// a bad update becomes unrecoverable. Round 29: the
	// snapshot is transactional — if Apply then fails before
	// the operation really starts (helper request, download,
	// systemd-run), the prior .prev/state are restored, so a
	// failed attempt never leaves a phantom target/rollback
	// state behind. (Moving the snapshot after the start
	// would race the installer replacing the binary.)
	op.Touch(PhaseSnapshot)
	snapshotCleanup, snapshotCommit, err := c.snapshotPreviousTx(tag,
		func() { op.Touch(PhaseSnapshot) })
	if err != nil {
		return fmt.Errorf("update: could not snapshot current binary for rollback: %w", err)
	}
	fail := func(err error) error {
		if cerr := snapshotCleanup(); cerr != nil {
			return fmt.Errorf("%w (also restoring pre-update snapshot state: %v)", err, cerr)
		}
		return err
	}
	if c.helperAvailable() {
		// Standard non-root install: hand the request to the
		// root-owned helper via its .path unit. The helper —
		// not this daemon — downloads the official installer
		// for exactly this tag, verifies it against the
		// release SHA256SUMS.txt and runs it; the request
		// file carries nothing but the validated tag.
		op.Touch(PhasePreparing)
		if err := c.writeUpdateRequest("update", tag); err != nil {
			return fail(err)
		}
		// Request landed: the helper owns the operation now.
		op.Handoff(PhaseWaitingHelper)
		started = true
		snapshotCommit()
		return nil
	}
	dir, err := os.MkdirTemp("", "wpdns-update-")
	if err != nil {
		return fail(err)
	}
	script := filepath.Join(dir, "install-rmd-panel.sh")
	op.Touch(PhaseDownloading)
	// Round 60: two downloads can outlive the 5m stale guard;
	// heartbeat the operation while fetching.
	stopTouch := make(chan struct{})
	go func() {
		// Round 67: heartbeat is not progress. Touch at most
		// the download budget; after that the stale window
		// can recover a wedged fetch instead of the ticker
		// keeping it immortal.
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		deadline := time.Now().Add(6 * time.Minute)
		for {
			select {
			case <-stopTouch:
				return
			case <-t.C:
				if time.Now().After(deadline) {
					return
				}
				op.Touch(PhaseDownloading)
			}
		}
	}()
	err = c.fetchVerified(ctx, tag, script)
	close(stopTouch)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	// --collect removes the unit afterwards; a still-running unit of the same
	// name makes systemd-run fail, which is the cross-process guard.
	// Mark the handoff BEFORE launching: a crash after launch
	// must not leave a daemon-owned phase that stale-clears
	// under the running installer (its own guard snapshot/
	// create at arm time is the backstop, not the plan).
	op.Handoff(PhaseInstalling)
	err = c.run("systemd-run", "--unit="+updateUnit, "--collect", "--quiet",
		"--setenv=RMD_PANEL_RELEASE_TAG="+tag,
		"--setenv=WHITEPRIVATEDNS_REF="+tag,
		"bash", script)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fail(fmt.Errorf("update: could not start the updater: %w", err))
	}
	started = true
	snapshotCommit()
	return nil
}

// fetchVerified downloads the release's updater and refuses it unless its
// SHA-256 matches the release's checksums.txt.
func (c *Checker) fetchVerified(ctx context.Context, tag, dest string) error {
	base := c.downloadBase + "/" + tag
	// Real release assets: SHA256SUMS.txt + install-rmd-panel.sh
	// (checksums.txt / whiteprivatedns-update.sh never existed in
	// a published release, so every apply failed at this step).
	sums, err := c.get(ctx, base+"/SHA256SUMS.txt", 1<<20)
	if err != nil {
		return err
	}
	const asset = "install-rmd-panel.sh"
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			want = strings.ToLower(f[0])
		}
	}
	if len(want) != 64 {
		return errors.New("update: release has no checksum for the updater")
	}
	body, err := c.get(ctx, base+"/"+asset, maxScriptSize)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != want {
		return errors.New("update: updater checksum mismatch")
	}
	// Fsync before returning: this script is executed next, and
	// a power cut must not leave a torn updater behind.
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// parseDownloadRetryAfter reads a Retry-After header value
// (round 58): delta-seconds or an HTTP-date, capped at
// downloadRetryAfterCap. Unparseable/past values yield 0 so
// the normal backoff applies.
func parseDownloadRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0
		}
		d = time.Duration(secs) * time.Second
	} else if when, err := http.ParseTime(raw); err == nil {
		d = when.Sub(now)
		if d <= 0 {
			return 0
		}
	} else {
		return 0
	}
	if d > downloadRetryAfterCap {
		d = downloadRetryAfterCap
	}
	return d
}

// errDownloadStalled marks an attempt aborted by the stall
// watchdog (round 58), distinct from the overall budget
// expiring: a stall is retryable, budget expiry is not.
var errDownloadStalled = errors.New("update: download stalled (no bytes received)")

// readDownloadBody reads up to remain bytes from body,
// aborting via cancel when no fresh byte arrives for
// downloadStallTimeout (round 58). The watchdog is armed per
// chunk, so a slow-but-alive lane is never cut; only a hung
// body is. Bytes read before a stall/error are returned for
// Range resume.
func readDownloadBody(body io.Reader, remain int64, cancel context.CancelFunc) ([]byte, error) {
	if remain < 0 {
		remain = 0
	}
	var stalled atomic.Bool
	watchdog := time.AfterFunc(downloadStallTimeout, func() {
		stalled.Store(true)
		cancel()
	})
	defer watchdog.Stop()
	var buf []byte
	chunk := make([]byte, 32<<10)
	for int64(len(buf)) < remain {
		want := chunk
		if left := remain - int64(len(buf)); left < int64(len(want)) {
			want = want[:left]
		}
		n, err := body.Read(want)
		if n > 0 {
			buf = append(buf, want[:n]...)
			watchdog.Reset(downloadStallTimeout)
		}
		if err != nil {
			if err == io.EOF {
				return buf, nil
			}
			if stalled.Load() {
				return buf, errDownloadStalled
			}
			return buf, err
		}
	}
	return buf, nil
}

// get downloads a release asset (round 53): generous overall
// budget separate from the 30s metadata timeout, retries on
// transient failures, and HTTP Range resume from the bytes
// already received -- one stalled/cut lane no longer fails
// the whole apply while curl on the same host succeeds.
// Round 58: a hung body aborts early on the stall watchdog
// instead of burning the whole budget, and Retry-After on
// 429/503 is honoured (capped) before the next attempt.
func (c *Checker) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	client := c.downloadClient
	if client == nil {
		client = c.client
	}
	ctx, cancel := context.WithTimeout(ctx, downloadBudget)
	defer cancel()
	var buf []byte
	var lastErr error
	var retryAfter time.Duration
	for attempt := 1; attempt <= downloadAttempts; attempt++ {
		if attempt > 1 {
			delay := downloadRetryBase << (attempt - 2)
			if retryAfter > delay {
				delay = retryAfter
			}
			retryAfter = 0
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		// Per-attempt context: the stall watchdog cancels
		// only this attempt, never the overall budget.
		attemptCtx, attemptCancel := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, u, nil)
		if err != nil {
			attemptCancel()
			return nil, err
		}
		req.Header.Set("User-Agent", "WhitePrivateDns-update")
		if len(buf) > 0 {
			req.Header.Set("Range",
				fmt.Sprintf("bytes=%d-", len(buf)))
		}
		resp, err := client.Do(req)
		if err != nil {
			attemptCancel()
			lastErr = err
			continue
		}
		func() {
			defer resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusOK:
				// Range ignored (or fresh): restart.
				buf = buf[:0]
			case resp.StatusCode == http.StatusPartialContent &&
				len(buf) > 0:
				cr := resp.Header.Get("Content-Range")
				want := fmt.Sprintf("bytes %d-", len(buf))
				if !strings.HasPrefix(cr, want) {
					buf = buf[:0]
					lastErr = fmt.Errorf(
						"update: bad Content-Range %q", cr)
					return
				}
			case resp.StatusCode ==
				http.StatusRequestedRangeNotSatisfiable &&
				len(buf) > 0:
				// Already have every byte; the caller's
				// checksum decides.
				lastErr = nil
				return
			default:
				lastErr = fmt.Errorf(
					"update: %s answered %s", u, resp.Status)
				if resp.StatusCode == http.StatusTooManyRequests ||
					resp.StatusCode == http.StatusServiceUnavailable ||
					resp.StatusCode == http.StatusForbidden {
					retryAfter = parseDownloadRetryAfter(
						resp.Header.Get("Retry-After"),
						time.Now())
				}
				// Round 62: GitHub's secondary rate limit
				// answers 403 (the host panel already treats
				// it as transient); it was deterministic
				// here, so one rate-limited answer failed
				// the whole server update with no retry.
				if resp.StatusCode != http.StatusRequestTimeout &&
					resp.StatusCode != http.StatusTooManyRequests &&
					resp.StatusCode != http.StatusForbidden &&
					resp.StatusCode < 500 {
					// Deterministic answer: no retry.
					attempt = downloadAttempts
				}
				return
			}
			remain := limit + 1 - int64(len(buf))
			b, rerr := readDownloadBody(resp.Body, remain, attemptCancel)
			buf = append(buf, b...)
			lastErr = rerr
			if lastErr == nil && len(buf) == 0 {
				// Round 62: a zero-byte 200 with no
				// Content-Length (chunked/clean-cut lane)
				// returned empty success and died later as
				// a terminal checksum mismatch after one
				// attempt. No release asset is empty.
				lastErr = errors.New(
					"update: download returned zero bytes")
			}
		}()
		attemptCancel()
		if lastErr == nil {
			if int64(len(buf)) > limit {
				return nil, errors.New("update: download too large")
			}
			return buf, nil
		}
		if int64(len(buf)) > limit {
			return nil, errors.New("update: download too large")
		}
		if ctx.Err() != nil {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// helperAvailable reports whether the root update helper is
// really usable: both unit files and the helper script exist,
// and the path watcher is enabled AND active. A unit file alone
// proved nothing — a disabled watcher or deleted script left
// requests unclaimed forever while the daemon reported the
// update as started.
func (c *Checker) helperAvailable() bool {
	for _, path := range []string{c.helperUnit, c.helperSvc, c.helperExec} {
		if path == "" {
			return false
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	if c.helperExec != "" {
		if info, err := os.Stat(c.helperExec); err != nil ||
			info.Mode()&0o111 == 0 {
			return false
		}
	}
	query := c.systemctlOut
	if query == nil {
		return false
	}
	enabled, err := query("is-enabled", "rmd-panel-update.path")
	if err != nil || enabled != "enabled" {
		return false
	}
	active, err := query("is-active", "rmd-panel-update.path")
	return err == nil && active == "active"
}

// helperServiceRunning reports whether the helper oneshot is
// executing right now (a queued request behind it is claimed
// late legitimately, not lost).
func (c *Checker) helperServiceRunning() bool {
	if c.systemctlOut == nil {
		return false
	}
	active, err := c.systemctlOut("is-active", "rmd-panel-update.service")
	return err == nil && active == "active"
}

// writeUpdateRequest atomically drops the one-shot request the
// root helper's .path unit watches. A fresh existing request is
// the cross-process in-progress guard.
func (c *Checker) writeUpdateRequest(action, tag string) error {
	if action != "update" && action != "rollback" {
		return fmt.Errorf("update: unknown helper action %q", action)
	}
	if action == "update" && !tagRe.MatchString(tag) {
		return fmt.Errorf("update: invalid tag %q", tag)
	}
	path := filepath.Join(c.installDir(), updateRequestName)
	// The operation state file (acquired by the caller) is the
	// in-progress guard. A leftover request here means the
	// previous operation's request was never claimed and its
	// guard already recovered/expired, or the helper is about
	// to claim it — refuse rather than overwrite a live request.
	// Round 46: a leftover OLDER than claimWindow with the
	// helper not running is an orphan, not a live request:
	// quarantine it under the operation lock instead of
	// refusing every Apply with 409 forever. (The acquire
	// path already quarantines an orphan with no operation
	// record; this covers one that aged/appeared between
	// acquire and write.)
	if _, err := os.Stat(path); err == nil {
		cleared := false
		_ = c.withOperationLock(func() error {
			cleared = c.quarantineStaleUpdateRequestLocked(time.Now())
			return nil
		})
		if !cleared {
			if op, active := c.operationActive(time.Now()); active {
				return inProgressError(op, time.Now())
			}
			return fmt.Errorf(
				"%w: an update request is already waiting for the helper",
				ErrInProgress)
		}
	}
	raw, err := json.Marshal(map[string]any{
		"action": action, "tag": tag,
		"requested_at": time.Now().Unix(),
	})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("update: could not write update request: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("update: could not write update request: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("update: could not write update request: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("update: could not write update request: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("update: could not write update request: %w", err)
	}
	return syncDir(c.installDir())
}

// syncDir fsyncs a directory so a rename inside it survives a
// power cut.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// applyBlocker explains why this process cannot update itself, or "" if it can.
// The standard install runs the daemon as the unprivileged
// rmd-panel user; in-panel update/rollback then goes through the
// root-owned helper the installer sets up (see writeUpdateRequest).
// A root daemon on the standard layout keeps the direct
// systemd-run path. Anything else is refused with the reason.
func (c *Checker) applyBlocker() string {
	switch {
	case runtime.GOOS != "linux":
		return "Self-update is only available on Linux installs managed by systemd."
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "Running in Docker: pull the new image and recreate the container instead."
	}
	executable := c.executable
	if executable == nil {
		executable = os.Executable
	}
	exe, err := executable()
	if err != nil || filepath.Clean(exe) != installedBin {
		// Tests point dir at a temp install; production has no dir.
		if c.dir == "" {
			return "Self-update only supports the standard install at /opt/rmd-panel."
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil && c.dir == "" {
		return "This host is not running systemd."
	}
	if c.helperAvailable() {
		return ""
	}
	euid := c.euid
	if euid == nil {
		euid = os.Geteuid
	}
	if euid() != 0 {
		return "In-panel update needs the root update helper, which this install does not have yet. Re-run the panel installer once as root (sudo bash install-rmd-panel.sh) to install it, or update by re-running the installer."
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return "systemd-run is not available on this host."
	}
	return ""
}

// ---- version comparison (SemVer 2.0 precedence) ----

func parse(tag string) (core [3]int, pre []string) {
	tag = strings.TrimPrefix(tag, "v")
	if i := strings.IndexByte(tag, '-'); i >= 0 {
		pre = strings.Split(tag[i+1:], ".")
		tag = tag[:i]
	}
	for i, p := range strings.SplitN(tag, ".", 3) {
		core[i], _ = strconv.Atoi(p)
	}
	return core, pre
}

// Newer reports whether tag a has higher precedence than tag b.
func Newer(a, b string) bool {
	ac, ap := parse(a)
	bc, bp := parse(b)
	for i := range ac {
		if ac[i] != bc[i] {
			return ac[i] > bc[i]
		}
	}
	switch {
	case len(ap) == 0 && len(bp) == 0:
		return false
	case len(ap) == 0:
		return true
	case len(bp) == 0:
		return false
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		an, aerr := strconv.Atoi(ap[i])
		bn, berr := strconv.Atoi(bp[i])
		switch {
		case aerr == nil && berr == nil:
			return an > bn
		case aerr == nil:
			return false // numeric identifiers sort below alphanumeric ones
		case berr == nil:
			return true
		default:
			return ap[i] > bp[i]
		}
	}
	return len(ap) > len(bp)
}

// InProgress reports whether an update/rollback/snapshot
// operation is running in ANY process: the persisted operation
// state is authoritative (it survives the daemon restart the
// update itself causes); the in-process flag only covers the
// moments inside an Apply call before the guard lands. Round
// 48: no time window -- once the guard clears, the operation
// is over and this answers false immediately.
func (c *Checker) InProgress() bool {
	_, active := c.Operation()
	return active
}

// Operation returns the running operation's status (action,
// tag, phase, start, last heartbeat) for the panel UI, and
// whether one is running at all.
func (c *Checker) Operation() (OperationStatus, bool) {
	if op, active := c.operationActive(time.Now()); active {
		return op.status(), true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.applying {
		return OperationStatus{
			Action: "update", Tag: c.applyingTag,
			Phase:     PhasePreparing,
			StartedAt: c.applyingStarted.Unix(),
			UpdatedAt: c.applyingStarted.Unix(),
			Heartbeat: true,
		}, true
	}
	return OperationStatus{}, false
}

package nodeagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Root side of panel-requested reinstall. The systemd path unit
// watches the instance data dir for reinstall-request.json and
// starts the root-owned helper, which verifies the installed
// binary against the root checksum record and execs a copy of it
// as root with `node apply-reinstall-request` — exactly the
// staged-update trust path. This command then:
//
//  1. claims the request (atomic rename; a leftover .processing
//     from an interrupted run is reported failed, never re-run),
//  2. downloads the official node installer over HTTPS from the
//     same release URL as the manual install command, into the
//     root-only etc dir (the service user must never be able to
//     swap the script root executes),
//  3. runs the real `reinstall --instance --name <instance> --yes`
//     (with --new-token scoped to the requesting connection), so
//     preflight beside Pasarguard/Sanaei, identity preservation,
//     health checks and full rollback are the installer's own,
//  4. writes the honest outcome (succeeded|failed|rolled_back)
//     to reinstall-result.json for the agent to report.
//
// The installer's raw output goes to the journal only; the panel
// message is a fixed short Persian sentence, so no token or local
// detail can leak into the panel UI or logs there.

// reinstallInstallerURL is the ONLY installer source a panel
// reinstall may use: the official release asset, the same URL the
// manual install/reinstall commands fetch. A var so tests can
// point it at a local server.
var reinstallInstallerURL = "https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh"

// reinstallTransport is a test seam for the installer download.
var reinstallTransport http.RoundTripper

const (
	maxReinstallInstallerBytes = 8 << 20
	// Timeout accounting (rounds 17+18), one budget per phase
	// and the phases sum inside the systemd unit's
	// TimeoutStartSec: helper flock wait 240s (shell) +
	// installer+SHA256SUMS download 180s (ONE deadline for both
	// files, counted in the same budget) + installer run 1500s
	// + TERM rollback grace 360s (round 18: cancel is SIGTERM
	// first so the installer trap can roll back a mid-swap
	// reinstall; SIGKILL only after the grace) + staged-update
	// queue 15s + tail < 2400s unit. The installer's own binary
	// download shares the run budget via
	// RMD_NODE_INSTALLER_DEADLINE_EPOCH instead of its unbounded
	// retry worst case. The agent's running expiry covers the
	// whole unit window plus its TimeoutStopSec tail, and expiry
	// defers while the instance operation lock is held (queued
	// behind a manual operation) up to twice that.
	reinstallDownloadTimeout = 3 * time.Minute
	reinstallRunTimeout      = 25 * time.Minute
	reinstallKillGrace       = 360 * time.Second
	reinstallHelperFlockWait = 240 * time.Second
	reinstallUnitTimeout     = 2400 * time.Second
)

// reinstallSyncDir is a test seam for the claim/finish directory
// fsyncs (round 17 power-cut durability).
var reinstallSyncDir = syncDir

type reinstallRunner func(ctx context.Context, env []string, name string, args ...string) (string, error)

type reinstallApplier struct {
	cfg     *InstanceConfig
	unit    string
	etcDir  string // root-only dir for the downloaded installer
	run     reinstallRunner
	now     func() time.Time
	timeout time.Duration
	ran     bool // the installer actually executed (cooldown)
}

func defaultReinstallRunner(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	prepareCommandKill(cmd, reinstallKillGrace)
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &tailWriter{buf: &buf, max: 256 << 10}
	cmd.Stderr = cmd.Stdout
	err := cmd.Run()
	return buf.String(), err
}

// tailWriter keeps only the last max bytes (installer output can
// be long; the classification phrases are at the end).
type tailWriter struct {
	buf *bytes.Buffer
	max int
}

func (w *tailWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.buf.Write(p)
	if w.buf.Len() > w.max {
		rest := append([]byte(nil), w.buf.Bytes()[w.buf.Len()-w.max:]...)
		w.buf.Reset()
		w.buf.Write(rest)
	}
	return n, nil
}

// ApplyReinstallRequest runs one claimed panel reinstall request
// for this instance. unit must be this instance's own service.
func ApplyReinstallRequest(cfg *InstanceConfig, unit string) error {
	if !updateUnitPattern.MatchString(unit) {
		return fmt.Errorf("reinstall unit %q is not an rmd-node instance service", unit)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(unit, "rmd-node-"), ".service")
	a := &reinstallApplier{
		cfg: cfg, unit: unit,
		etcDir:  filepath.Join("/etc", "rmd-node-"+name),
		run:     defaultReinstallRunner,
		now:     time.Now,
		timeout: reinstallRunTimeout,
	}
	return a.apply(context.Background())
}

func (a *reinstallApplier) instanceName() string {
	return strings.TrimSuffix(strings.TrimPrefix(a.unit, "rmd-node-"), ".service")
}

func (a *reinstallApplier) apply(ctx context.Context) error {
	if !updateUnitPattern.MatchString(a.unit) {
		return fmt.Errorf("reinstall unit %q is not an rmd-node instance service", a.unit)
	}
	// One operation per instance, shared with the installer and
	// the staged-update applier. The root helper holds the flock
	// and says so via RMD_NODE_LOCK_HELD=1.
	releaseInstance, err := acquireInstanceLock(a.unit)
	if err != nil {
		return err
	}
	defer releaseInstance()
	// A staged update left pending behind this reinstall must not
	// stall: queue the update unit (no-block; it waits for the
	// instance lock this process releases on exit).
	defer a.queueStagedUpdate(ctx)

	reqPath := a.cfg.reinstallRequestPath()
	procPath := a.cfg.reinstallProcessingPath()
	// parkBad moves a permanently-invalid request aside
	// (round 17): the .path watcher fires on PathExists, so a
	// corrupt/symlink request left in place re-ran this helper
	// in a tight loop forever, and a corrupt one got no result
	// at all. Parked as .bad it is inspectable, the watcher
	// goes quiet, and the directory fsync makes the park
	// survive a power cut.
	parkBad := func(path string) {
		if err := os.Rename(path, path+".bad"); err != nil {
			_ = os.Remove(path)
		}
		_ = reinstallSyncDir(a.cfg.DataDir)
	}
	// Leftover .processing: a previous run claimed a request and
	// died before writing its result (power cut, kill). It is
	// reported failed and never executed again — the agent's
	// dedupe state already says running for that id, and only an
	// honest terminal report can close it. Round 17: if a
	// terminal result for that id already exists, the .processing
	// file is a power-cut resurrection of the finish-time removal
	// — the recorded outcome stands and is never overwritten
	// with a false "interrupted/failed".
	if _, err := os.Lstat(procPath); err == nil {
		leftover, lerr := readReinstallRequest(procPath)
		switch {
		case lerr == nil && reinstallIDPattern.MatchString(leftover.ID):
			if !a.hasTerminalResult(leftover) {
				a.ran = true // it executed (or died trying): cooldown
				_ = a.writeResult(leftover, "failed",
					"نصب مجدد نیمه‌کاره قطع شد و نتیجهٔ آن نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره از پنل درخواست بدهید.")
			}
			_ = os.Remove(procPath)
			_ = reinstallSyncDir(a.cfg.DataDir)
		default:
			// Unreadable/invalid leftover: no id to report a
			// result for; park it so the watcher goes quiet.
			parkBad(procPath)
		}
		if _, err := os.Lstat(reqPath); err != nil {
			return fmt.Errorf("previous panel reinstall was interrupted; reported failed, nothing re-run")
		}
		// A fresh request is also waiting: fall through to it.
	}
	if _, err := os.Lstat(reqPath); err != nil {
		if os.IsNotExist(err) {
			return nil // path unit fired with nothing requested
		}
		return fmt.Errorf("stat reinstall request: %w", err)
	}
	// Claim atomically: exactly one helper run executes a request.
	if err := os.Rename(reqPath, procPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("claim reinstall request: %w", err)
	}
	// Round 17: the claim rename is only durable once the
	// directory is fsynced; without it a power cut resurrects
	// reinstall-request.json and the reinstall executes a
	// second time. If durability cannot be proven, do not
	// execute: park the claim and report honestly.
	if err := reinstallSyncDir(a.cfg.DataDir); err != nil {
		req, rerr := readReinstallRequest(procPath)
		parkBad(procPath)
		if rerr == nil && reinstallIDPattern.MatchString(req.ID) {
			_ = a.writeResult(req, "failed",
				"نصب مجدد شروع نشد: ثبت درخواست روی دیسک سرور نود قطعی نشد؛ وضعیت دیسک را بررسی کنید و دوباره از پنل درخواست بدهید.")
		}
		return fmt.Errorf("claim reinstall request durability: %w; nothing executed", err)
	}
	if info, lerr := os.Lstat(procPath); lerr != nil ||
		info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		parkBad(procPath)
		return fmt.Errorf("reinstall request is not a regular file; parked, nothing changed")
	}
	req, err := readReinstallRequest(procPath)
	if err != nil || !reinstallIDPattern.MatchString(req.ID) ||
		(req.Connection != "" && !instanceIDPattern.MatchString(req.Connection)) {
		// A parseable id still gets an honest terminal result
		// (round 17: a corrupt request used to vanish with no
		// result and the panel waited for the running expiry).
		if err == nil && reinstallIDPattern.MatchString(req.ID) {
			_ = a.writeResult(req, "failed",
				"درخواست نصب مجدد روی سرور نود خراب بود و شروع نشد؛ دوباره از پنل درخواست بدهید.")
		}
		parkBad(procPath)
		return fmt.Errorf("reinstall request is corrupt; parked, nothing changed")
	}
	finish := func(state, message string, retErr error) error {
		if werr := a.writeResult(req, state, message); werr != nil && retErr == nil {
			retErr = fmt.Errorf("write reinstall result: %w", werr)
		}
		// Round 17: remove + directory fsync, so a power cut
		// cannot resurrect .processing and flip a recorded
		// success to "interrupted/failed" on the next run.
		if rerr := os.Remove(procPath); rerr != nil && !os.IsNotExist(rerr) && retErr == nil {
			retErr = fmt.Errorf("remove reinstall processing file: %w", rerr)
		}
		if serr := reinstallSyncDir(a.cfg.DataDir); serr != nil && retErr == nil {
			retErr = fmt.Errorf("sync reinstall claim removal: %w", serr)
		}
		return retErr
	}
	// A resurrected request whose outcome is already recorded
	// (power cut between result write and claim removal) is
	// never executed again.
	if a.hasTerminalResult(req) {
		_ = os.Remove(procPath)
		_ = reinstallSyncDir(a.cfg.DataDir)
		return fmt.Errorf("panel reinstall %s already has a recorded result; nothing re-run", req.ID)
	}
	if req.ExpiresAt > 0 && a.now().Unix() > req.ExpiresAt {
		return finish("failed",
			"مهلت این درخواست نصب مجدد گذشته بود و شروع نشد؛ دوباره از پنل درخواست بدهید.",
			fmt.Errorf("reinstall request %s expired before it started", req.ID))
	}
	installer, err := a.downloadInstaller(ctx)
	if err != nil {
		if errors.Is(err, errReinstallDowngrade) {
			return finish("failed",
				"نصب مجدد شروع نشد: نسخهٔ نصاب رسمی از نسخهٔ فعلی نود قدیمی‌تر بود و برای جلوگیری از برگشت نسخه اجرا نشد؛ چیزی تغییر نکرد.",
				fmt.Errorf("download node installer: %w", err))
		}
		return finish("failed",
			"نصب مجدد شروع نشد: دانلود نصاب رسمی نود ناموفق بود؛ اتصال سرور نود به اینترنت را بررسی کنید و دوباره درخواست بدهید.",
			fmt.Errorf("download node installer: %w", err))
	}
	defer os.Remove(installer)

	args := []string{installer, "reinstall", "--instance",
		"--name", a.instanceName(), "--yes"}
	if req.NewToken {
		args = append(args, "--new-token")
		if req.Connection != "" {
			args = append(args, "--new-token-panel", req.Connection)
		}
	}
	a.ran = true
	rctx, cancel := context.WithTimeout(ctx, a.timeout)
	// One shared deadline for the installer child (round 18):
	// its binary download (3 attempts x curl retries) used to
	// have a worst case far past this run timeout, so the
	// applier killed it mid-download -- or, on a slow-but-
	// progressing download, mid-swap. The installer caps every
	// download phase by the time left to this deadline minus
	// its swap/health/rollback reserve.
	deadline := a.now().Add(a.timeout).Unix()
	output, runErr := a.run(rctx, reinstallChildEnv(deadline), "/bin/bash", args...)
	cancel()
	// Installer output to the journal (it never prints tokens);
	// the panel only ever sees the fixed message below.
	if strings.TrimSpace(output) != "" {
		fmt.Fprintf(os.Stderr, "panel reinstall installer output:\n%s\n", output)
	}
	state, message := classifyReinstallOutcome(runErr, output, req.NewToken)
	if runErr != nil {
		return finish(state, message,
			fmt.Errorf("panel reinstall %s: %s (%v)", req.ID, state, runErr))
	}
	return finish(state, message, nil)
}

// classifyReinstallOutcome maps the installer exit + output to the
// contract state. Rollback wording in the installer's own Persian
// failure messages distinguishes rolled_back from a plain failure
// (e.g. a port-conflict preflight that changed nothing).
func classifyReinstallOutcome(runErr error, output string, newToken bool) (string, string) {
	if runErr == nil {
		if newToken {
			return "succeeded", "نصب مجدد نود با موفقیت تمام شد؛ توکن جدید صادر و توکن قبلی باطل شد و هویت و کاربران و زمان باقی‌مانده حفظ شد."
		}
		return "succeeded", "نصب مجدد نود با موفقیت تمام شد؛ هویت و کاربران و زمان باقی‌مانده حفظ شد و همان توکن قبلی ماند."
	}
	switch {
	case strings.Contains(output, "تعارض پورت"):
		return "failed", "نصب مجدد به‌خاطر تعارض پورت روی سرور نود انجام نشد و چیزی تغییر نکرد؛ سرویس اشغال‌کننده را روی سرور بررسی کنید."
	case strings.Contains(output, "برگشت"):
		return "rolled_back", "نصب مجدد کامل نشد و نود به وضعیت قبلی برگشت؛ هویت نود حفظ شد."
	default:
		return "failed", "نصب مجدد نود ناموفق بود؛ جزئیات در لاگ سرور نود است و وضعیت نود را بررسی کنید."
	}
}

func readReinstallRequest(path string) (*reinstallRequest, error) {
	raw, err := readStateFileBounded(path, 64<<10)
	if err != nil {
		return nil, err
	}
	var req reinstallRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// hasTerminalResult reports whether a recorded outcome for
// this exact request already exists (its own per-connection
// slot, or the legacy shared slot from an older applier).
func (a *reinstallApplier) hasTerminalResult(req *reinstallRequest) bool {
	paths := []string{a.cfg.reinstallResultPathFor(req.Connection)}
	if legacy := a.cfg.reinstallResultPath(); legacy != paths[0] {
		paths = append(paths, legacy)
	}
	for _, path := range paths {
		raw, err := readStateFileBounded(path, 64<<10)
		if err != nil {
			continue
		}
		var res reinstallResult
		if json.Unmarshal(raw, &res) != nil {
			continue
		}
		if res.ID == req.ID && res.Connection == req.Connection {
			switch res.State {
			case "succeeded", "failed", "rolled_back":
				return true
			}
		}
	}
	return false
}

func (a *reinstallApplier) writeResult(req *reinstallRequest, state, message string) error {
	raw, err := marshalJSONIndent(reinstallResult{
		ID: req.ID, Connection: req.Connection, State: state,
		Message: message, UpdatedAt: a.now().Unix(),
	})
	if err != nil {
		return err
	}
	// Per-connection slot (round 17): another customer's result
	// can never overwrite this one before it is adopted.
	// 0644: the agent (service user) reads and deletes it; no
	// secret inside.
	if err := writeFileAtomic(a.cfg.reinstallResultPathFor(req.Connection), raw, 0o644); err != nil {
		return err
	}
	// Shared-gateway cooldown record: only an executed reinstall
	// (the installer ran, or died mid-run) cools the gateway
	// down for other connections; a request that never started
	// (expired, download failed, corrupt) does not.
	if a.ran {
		cdRaw, err := marshalJSONIndent(reinstallCooldown{
			Connection: req.Connection, ID: req.ID,
			FinishedAt: a.now().Unix(),
		})
		if err == nil {
			_ = writeFileAtomic(a.cfg.reinstallCooldownPath(), cdRaw, 0o644)
		}
	}
	return nil
}

// queueStagedUpdate starts the update unit without blocking when
// a staged update is waiting, so it applies as soon as this
// process releases the instance lock.
func (a *reinstallApplier) queueStagedUpdate(ctx context.Context) {
	if _, err := os.Lstat(a.cfg.stagedUpdateMeta()); err != nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	unit := "rmd-node-" + a.instanceName() + "-update.service"
	_, _ = a.run(rctx, reinstallChildEnv(0), "systemctl",
		"start", "--no-block", unit)
}

// reinstallChildEnv is the installer child's environment: our lock
// is already held by the helper ancestor (the installer must not
// flock against itself or unlock it), the watcher start at the
// end of the install is skipped (this process queues it), and
// join-code/panel/fake-root variables from any ambient environment
// can never redirect a panel reinstall.
func reinstallChildEnv(deadlineEpoch int64) []string {
	drop := map[string]bool{
		"RMD_NODE_JOIN_CODE": true, "RMD_NODE_JOIN_TOKEN": true,
		"RMD_PANEL_URL": true, "RMD_NODE_ROOT": true,
		"RMD_NODE_JOIN_WAIT_SECONDS": true,
		// The deadline is ours to set, never ambient.
		"RMD_NODE_INSTALLER_DEADLINE_EPOCH": true,
	}
	env := []string{}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if drop[key] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"RMD_NODE_INSTALLER_LOCK_HELD=1",
		"RMD_NODE_SKIP_UPDATE_WATCHER_START=1",
	)
	if deadlineEpoch > 0 {
		env = append(env, fmt.Sprintf(
			"RMD_NODE_INSTALLER_DEADLINE_EPOCH=%d", deadlineEpoch))
	}
	return env
}

// downloadInstaller fetches the official installer into the
// root-only etc dir and verifies it against the SHA256SUMS.txt
// of the SAME release (round 17: the script root executes was
// previously trusted on shape markers alone). Installer and
// sums share ONE download deadline so the unit timeout
// accounting is exact; a checksum mismatch retries the pair
// once (a release published between the two fetches), then
// refuses to execute anything.
func (a *reinstallApplier) downloadInstaller(ctx context.Context) (string, error) {
	if info, err := os.Lstat(a.etcDir); err != nil {
		return "", fmt.Errorf("node etc dir unavailable: %w", err)
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("node etc dir is not a real directory; refusing to download the installer there")
	} else if os.Geteuid() == 0 && !ownedByRoot(info) {
		return "", fmt.Errorf("node etc dir is not root-owned; refusing to download the installer there")
	}
	client := &http.Client{
		Transport: reinstallTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many installer redirects")
			}
			if req.URL.Scheme == "https" {
				switch req.URL.Host {
				case "github.com", "release-assets.githubusercontent.com",
					"objects.githubusercontent.com":
					return nil
				}
			}
			// Test servers (reinstallInstallerURL overridden) are
			// same-host by construction.
			if strings.HasPrefix(reinstallInstallerURL, "https://"+req.URL.Host+"/") ||
				strings.HasPrefix(reinstallInstallerURL, "http://"+req.URL.Host+"/") {
				return nil
			}
			return fmt.Errorf("installer redirect to untrusted host %s", req.URL.Host)
		},
	}
	rctx, cancel := context.WithTimeout(ctx, reinstallDownloadTimeout)
	defer cancel()
	fetch := func(url string, maxBytes int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "RMD-Node-Reinstall")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > maxBytes {
			return nil, fmt.Errorf("download %s: too large", url)
		}
		return body, nil
	}
	sumsURL := strings.TrimSuffix(reinstallInstallerURL, "install-rmd-node.sh") + "SHA256SUMS.txt"
	var body []byte
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		installerBody, err := fetch(reinstallInstallerURL, maxReinstallInstallerBytes)
		if err != nil {
			return "", err
		}
		sumsBody, err := fetch(sumsURL, 1<<20)
		if err != nil {
			return "", fmt.Errorf("installer checksum file: %w", err)
		}
		want, ok := sha256SumsEntry(string(sumsBody), "install-rmd-node.sh")
		if !ok {
			return "", fmt.Errorf("SHA256SUMS.txt has no install-rmd-node.sh entry; refusing to execute the installer")
		}
		sum := sha256.Sum256(installerBody)
		if hex.EncodeToString(sum[:]) != want {
			lastErr = fmt.Errorf("installer checksum mismatch against SHA256SUMS.txt; refusing to execute it")
			continue // release rollover between fetches: retry the pair once
		}
		body = installerBody
		lastErr = nil
		break
	}
	if body == nil {
		return "", lastErr
	}
	text := string(body)
	if !strings.HasPrefix(text, "#!") ||
		!strings.Contains(text, "RMD NODE") ||
		!strings.Contains(text, "cmd_reinstall") {
		return "", fmt.Errorf("downloaded file is not the RMD node installer; refusing to execute it")
	}
	// Round 71 anti-downgrade: "latest" can move backwards
	// (a release pulled/replaced), and a panel reinstall
	// must never install a strictly older release than the
	// running binary or the applied-update floor. The same
	// version is the ordinary reinstall and stays allowed.
	// The manual install command is unchanged.
	installerVersion, ok := parseInstallerVersion(text)
	if !ok {
		return "", fmt.Errorf("%w: installer carries no parseable INSTALLER_VERSION; refusing to execute it", errReinstallDowngrade)
	}
	if err := checkReinstallAntiDowngrade(
		installerVersion, a.cfg); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(a.etcDir, ".reinstall-installer-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	fail := func(err error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(body); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := syncDir(a.etcDir); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}

// errReinstallDowngrade marks a reinstall refused because
// the downloaded installer is strictly older than this node
// (round 71), so the panel message can say so honestly
// instead of blaming the download.
var errReinstallDowngrade = errors.New("reinstall downgrade refused")

// parseInstallerVersion extracts the release-stamped
// INSTALLER_VERSION="x.y.z" line from the installer script.
func parseInstallerVersion(text string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "INSTALLER_VERSION=") {
			continue
		}
		v := strings.TrimSpace(
			strings.TrimPrefix(line, "INSTALLER_VERSION="))
		v = strings.Trim(v, `"'`)
		if _, ok := parseUpdateVersion(v); !ok {
			return "", false
		}
		return v, true
	}
	return "", false
}

// checkReinstallAntiDowngrade refuses an installer strictly
// older than the running binary or the applied-update floor
// (round 71); the same version is allowed. A corrupt applied
// record refuses too — it may hide the floor.
func checkReinstallAntiDowngrade(installerVersion string, cfg *InstanceConfig) error {
	floors := []string{}
	if rv := runningVersion(); rv != "" {
		floors = append(floors, rv)
	}
	if cfg != nil {
		raw, err := readStateFileBounded(
			cfg.appliedUpdateMeta(), 64<<10)
		switch {
		case err == nil:
			var applied stagedUpdate
			if err := json.Unmarshal(raw, &applied); err != nil {
				return fmt.Errorf("%w: applied update state is corrupt and was preserved; refusing to reinstall", errReinstallDowngrade)
			}
			if applied.Version != "" {
				floors = append(floors, applied.Version)
			}
		case os.IsNotExist(err):
			// Fresh install: no applied floor yet.
		default:
			return fmt.Errorf("%w: read applied update state: %v", errReinstallDowngrade, err)
		}
	}
	for _, floor := range floors {
		if _, ok := parseUpdateVersion(floor); ok &&
			updateVersionNewer(floor, installerVersion) {
			return fmt.Errorf("%w: installer %s is older than running/applied %s", errReinstallDowngrade, installerVersion, floor)
		}
	}
	return nil
}

// sha256SumsEntry extracts one file's hex digest from a
// sha256sum-format listing ("<hex>  <name>" or "<hex> *<name>").
func sha256SumsEntry(sums, name string) (string, bool) {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != 64 {
			return "", false
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return "", false
		}
		return digest, true
	}
	return "", false
}

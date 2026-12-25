package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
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
	reinstallRunTimeout        = 25 * time.Minute
)

type reinstallRunner func(ctx context.Context, env []string, name string, args ...string) (string, error)

type reinstallApplier struct {
	cfg     *InstanceConfig
	unit    string
	etcDir  string // root-only dir for the downloaded installer
	run     reinstallRunner
	now     func() time.Time
	timeout time.Duration
}

func defaultReinstallRunner(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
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
	// Leftover .processing: a previous run claimed a request and
	// died before writing its result (power cut, kill). It is
	// reported failed and never executed again — the agent's
	// dedupe state already says running for that id, and only an
	// honest terminal report can close it.
	if _, err := os.Lstat(procPath); err == nil {
		if leftover, lerr := readReinstallRequest(procPath); lerr == nil && leftover.ID != "" {
			_ = a.writeResult(leftover, "failed",
				"نصب مجدد نیمه‌کاره قطع شد و نتیجهٔ آن نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره از پنل درخواست بدهید.")
		}
		_ = os.Remove(procPath)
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
	if info, lerr := os.Lstat(procPath); lerr != nil ||
		info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		_ = os.Remove(procPath)
		return fmt.Errorf("reinstall request is not a regular file; nothing changed")
	}
	req, err := readReinstallRequest(procPath)
	if err != nil || !reinstallIDPattern.MatchString(req.ID) ||
		(req.Connection != "" && !instanceIDPattern.MatchString(req.Connection)) {
		_ = os.Remove(procPath)
		return fmt.Errorf("reinstall request is corrupt; nothing changed")
	}
	finish := func(state, message string, retErr error) error {
		if werr := a.writeResult(req, state, message); werr != nil && retErr == nil {
			retErr = fmt.Errorf("write reinstall result: %w", werr)
		}
		_ = os.Remove(procPath)
		return retErr
	}
	if req.ExpiresAt > 0 && a.now().Unix() > req.ExpiresAt {
		return finish("failed",
			"مهلت این درخواست نصب مجدد گذشته بود و شروع نشد؛ دوباره از پنل درخواست بدهید.",
			fmt.Errorf("reinstall request %s expired before it started", req.ID))
	}
	installer, err := a.downloadInstaller(ctx)
	if err != nil {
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
	rctx, cancel := context.WithTimeout(ctx, a.timeout)
	output, runErr := a.run(rctx, reinstallChildEnv(), "/bin/bash", args...)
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

func (a *reinstallApplier) writeResult(req *reinstallRequest, state, message string) error {
	raw, err := marshalJSONIndent(reinstallResult{
		ID: req.ID, Connection: req.Connection, State: state,
		Message: message, UpdatedAt: a.now().Unix(),
	})
	if err != nil {
		return err
	}
	// 0644: the agent (service user) reads and deletes it; no
	// secret inside.
	return writeFileAtomic(a.cfg.reinstallResultPath(), raw, 0o644)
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
	_, _ = a.run(rctx, reinstallChildEnv(), "systemctl",
		"start", "--no-block", unit)
}

// reinstallChildEnv is the installer child's environment: our lock
// is already held by the helper ancestor (the installer must not
// flock against itself or unlock it), the watcher start at the
// end of the install is skipped (this process queues it), and
// join-code/panel/fake-root variables from any ambient environment
// can never redirect a panel reinstall.
func reinstallChildEnv() []string {
	drop := map[string]bool{
		"RMD_NODE_JOIN_CODE": true, "RMD_NODE_JOIN_TOKEN": true,
		"RMD_PANEL_URL": true, "RMD_NODE_ROOT": true,
		"RMD_NODE_JOIN_WAIT_SECONDS": true,
	}
	env := []string{}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if drop[key] {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"RMD_NODE_INSTALLER_LOCK_HELD=1",
		"RMD_NODE_SKIP_UPDATE_WATCHER_START=1",
	)
}

// downloadInstaller fetches the official installer into the
// root-only etc dir. The script itself is the same trust root as
// the manual `curl … | sudo bash` install command; the binary it
// installs is checksum-pinned inside it.
func (a *reinstallApplier) downloadInstaller(ctx context.Context) (string, error) {
	if info, err := os.Lstat(a.etcDir); err != nil {
		return "", fmt.Errorf("node etc dir unavailable: %w", err)
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("node etc dir is not a real directory; refusing to download the installer there")
	} else if os.Geteuid() == 0 && !ownedByRoot(info) {
		return "", fmt.Errorf("node etc dir is not root-owned; refusing to download the installer there")
	}
	client := &http.Client{
		Timeout:   3 * time.Minute,
		Transport: reinstallTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many installer redirects")
			}
			switch req.URL.Host {
			case "github.com", "release-assets.githubusercontent.com",
				"objects.githubusercontent.com":
				return nil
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
	rctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, reinstallInstallerURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "RMD-Node-Reinstall")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("installer download HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReinstallInstallerBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxReinstallInstallerBytes {
		return "", fmt.Errorf("installer download too large")
	}
	text := string(body)
	if !strings.HasPrefix(text, "#!") ||
		!strings.Contains(text, "RMD NODE") ||
		!strings.Contains(text, "cmd_reinstall") {
		return "", fmt.Errorf("downloaded file is not the RMD node installer; refusing to execute it")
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

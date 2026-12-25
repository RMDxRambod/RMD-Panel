package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Automatic staged-update application. The running agent only downloads
// and checksum-verifies a panel-pushed update into its data dir; a
// per-instance systemd .path unit then starts a root oneshot running
// a root-owned installer helper (never the staged binary), which
// swaps the binary, restarts only
// this instance, health-checks it and rolls back to the previous
// binary on failure. The installer no longer has to be run by hand
// for a panel-pushed update.

var updateUnitPattern = regexp.MustCompile(`^rmd-node-[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service$`)

type updateRunner func(ctx context.Context, name string, args ...string) error

type stagedUpdateApplier struct {
	cfg        *InstanceConfig
	unit       string
	binaryPath string
	run        updateRunner
	healthWait time.Duration
	sleep      func(time.Duration)
	now        func() time.Time
}

func defaultUpdateRunner(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "),
			err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ApplyStagedUpdate applies a verified staged update for this
// instance. unit must be this instance's own systemd service.
func ApplyStagedUpdate(cfg *InstanceConfig, unit string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate node binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	a := &stagedUpdateApplier{
		cfg: cfg, unit: unit, binaryPath: exe,
		run: defaultUpdateRunner, healthWait: 45 * time.Second,
		sleep: time.Sleep, now: time.Now,
	}
	return a.apply(context.Background())
}

func (a *stagedUpdateApplier) apply(ctx context.Context) error {
	if !updateUnitPattern.MatchString(a.unit) {
		return fmt.Errorf("update unit %q is not an rmd-node instance service", a.unit)
	}
	metaRaw, err := os.ReadFile(a.cfg.stagedUpdateMeta())
	if err != nil {
		if os.IsNotExist(err) {
			return nil // path unit fired with nothing staged
		}
		return fmt.Errorf("read staged update metadata: %w", err)
	}
	var meta stagedUpdate
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return fmt.Errorf("staged update metadata is corrupt; nothing changed: %w", err)
	}
	want := strings.ToLower(strings.TrimSpace(meta.SHA256))
	if _, ok := parseUpdateVersion(meta.Version); !ok || len(want) != 64 {
		return fmt.Errorf("staged update metadata is incomplete; nothing changed")
	}
	if _, err := hex.DecodeString(want); err != nil || meta.StagedAt < 0 || meta.IssuedAt < 0 {
		return fmt.Errorf("staged update metadata is corrupt; nothing changed")
	}
	if meta.StagedAt > a.now().Unix()+3600 {
		return fmt.Errorf("staged update metadata has a future staged_at; nothing changed")
	}
	// Stale staged update (e.g. keep-data reinstall months later)
	// must not apply: it may predate security fixes in the binary
	// installed since. 7-day window from staging.
	if meta.StagedAt > 0 && a.now().Unix()-meta.StagedAt > 7*24*3600 {
		_ = os.Rename(a.cfg.stagedUpdateMeta(), a.cfg.stagedUpdateMeta()+".expired")
		return fmt.Errorf("staged update %s expired (staged %d); refusing to apply", meta.Version, meta.StagedAt)
	}
	if rv := runningVersion(); rv != "" {
		if _, ok := parseUpdateVersion(rv); ok && !updateVersionNewer(meta.Version, rv) {
			// Already running it (or newer): if binary matches, record; else refuse downgrade.
			if sum, err := fileSHA256(a.cfg.stagedUpdateBinary()); err != nil || sum != want {
				return fmt.Errorf("staged update %s is not newer than running %s; downgrade refused", meta.Version, rv)
			}
		}
	}
	staged := a.cfg.stagedUpdateBinary()
	got, err := fileSHA256(staged)
	if err != nil {
		return fmt.Errorf("read staged update binary: %w", err)
	}
	if got != want {
		return fmt.Errorf("staged update checksum mismatch; current binary untouched")
	}
	if err := checkELFArch(staged); err != nil {
		return err
	}
	current, err := fileSHA256(a.binaryPath)
	if err != nil {
		return fmt.Errorf("read current binary: %w", err)
	}
	if current == want {
		if err := a.recordApplied(meta); err != nil {
			return fmt.Errorf("record applied update: %w", err)
		}
		_ = os.Remove(staged)
		_ = os.Remove(a.cfg.stagedUpdateMeta())
		return nil
	}
	prev := a.binaryPath + ".prev"
	if err := copyFileAtomic(a.binaryPath, prev, 0o755); err != nil {
		return fmt.Errorf("back up current binary: %w", err)
	}
	// The rollback target must be verified BEFORE the swap: a
	// truncated/wrong-arch .prev discovered after a failed update
	// leaves the node with neither binary runnable.
	if err := checkELFArch(prev); err != nil {
		return fmt.Errorf("previous binary backup is not usable, update not started: %w", err)
	}
	if prevSum, err := fileSHA256(prev); err != nil || prevSum != current {
		return fmt.Errorf("previous binary backup does not match the running binary, update not started")
	}
	if err := copyFileAtomicVerified(staged, a.binaryPath, 0o755, want); err != nil {
		return fmt.Errorf("install staged binary: %w", err)
	}
	started := a.now()
	if err := a.restartAndCheck(ctx, started, meta.Version); err == nil {
		if err := a.recordApplied(meta); err != nil {
			return fmt.Errorf("update %s healthy but recording applied state failed: %w", meta.Version, err)
		}
		_ = os.Remove(staged)
		_ = os.Remove(a.cfg.stagedUpdateMeta())
		return nil
	} else {
		healthErr := err
		// Record the failed issuance before anything else, so
		// the same directive can never be staged again — even if
		// the rollback itself struggles.
		if ferr := a.cfg.recordFailedUpdate(meta); ferr != nil {
			healthErr = fmt.Errorf("%v (also recording failed update: %w)", healthErr, ferr)
		}
		if rbErr := copyFileAtomicVerified(prev, a.binaryPath, 0o755, current); rbErr != nil {
			return fmt.Errorf("update %s failed health check (%v) and rollback copy failed: %w",
				meta.Version, healthErr, rbErr)
		}
		if rbErr := a.restartAndCheck(ctx, a.now(), ""); rbErr != nil {
			return fmt.Errorf("update %s failed health check (%v); rolled back but service still unhealthy: %w",
				meta.Version, healthErr, rbErr)
		}
		// Keep the staged files for inspection, but rename the meta
		// so the .path unit does not retry the same broken update in
		// a loop. A fresh panel directive re-stages it.
		_ = os.Rename(a.cfg.stagedUpdateMeta(),
			a.cfg.stagedUpdateMeta()+".failed")
		return fmt.Errorf("update %s failed health check and was rolled back: %w",
			meta.Version, healthErr)
	}
}

func (a *stagedUpdateApplier) restartAndCheck(ctx context.Context, since time.Time, expectVersion string) error {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err := a.run(rctx, "systemctl", "restart", a.unit)
	cancel()
	if err != nil {
		return err
	}
	deadline := a.now().Add(a.healthWait)
	stable := 0
	for {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		activeErr := a.run(rctx, "systemctl", "is-active", "--quiet", a.unit)
		cancel()
		if activeErr == nil && a.statusFresh(since, expectVersion) {
			stable++
			if stable >= 3 {
				return nil
			}
		} else {
			stable = 0
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			failedErr := a.run(rctx, "systemctl", "is-failed", "--quiet", a.unit)
			cancel()
			if failedErr == nil {
				return fmt.Errorf("service %s entered failed state", a.unit)
			}
		}
		if !a.now().Before(deadline) {
			return fmt.Errorf("service %s did not become healthy within %s", a.unit, a.healthWait)
		}
		a.sleep(time.Second)
	}
}

// statusFresh reports whether the restarted process has written its
// status file since the restart began (proof the new binary runs,
// not just that systemd forked something).
func (a *stagedUpdateApplier) statusFresh(since time.Time, expectVersion string) bool {
	st, err := LoadStatus(a.cfg)
	if err != nil {
		return false
	}
	if st.UpdatedAt < since.Unix()-2 || st.StartedAt < since.Unix()-2 {
		return false
	}
	// A fresh status in a broken state is not health: the new
	// binary must actually be serving (or legitimately idle:
	// disabled by the panel, pending approval, unjoined, offline
	// waiting for its first heartbeat).
	switch st.State {
	case "serving", "disabled", "pending_approval", "unjoined", "offline", "joining":
	default:
		return false
	}
	// Real health: the restarted process must report the expected
	// version, proving the NEW binary runs (not a stale status).
	if expectVersion != "" {
		want := strings.TrimPrefix(expectVersion, "v")
		got := strings.TrimPrefix(strings.TrimSpace(st.Version), "v")
		if i := strings.IndexByte(got, '-'); i >= 0 {
			got = got[:i]
		}
		if got != want {
			return false
		}
	}
	return true
}

// recordApplied remembers the newest applied release so a later
// directive cannot downgrade the node (see stageUpdate).
func (a *stagedUpdateApplier) recordApplied(meta stagedUpdate) error {
	raw, err := json.Marshal(stagedUpdate{
		Version: meta.Version, SHA256: meta.SHA256,
		StagedAt: a.now().Unix(), IssuedAt: meta.IssuedAt})
	if err != nil {
		return err
	}
	return writeFileAtomic(a.cfg.appliedUpdateMeta(), raw, 0o644)
}

// copyFileAtomicVerified copies and hashes in one pass, refusing to
// install bytes that do not match want (closes the check-then-copy
// TOCTOU on the staged file).
func copyFileAtomicVerified(src, dst string, perm os.FileMode, want string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".rmd-update-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hash), in); err != nil {
		tmp.Close()
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		tmp.Close()
		return fmt.Errorf("staged binary changed during install (checksum mismatch); current binary untouched")
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".rmd-update-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

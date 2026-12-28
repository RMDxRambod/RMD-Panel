package nodeagent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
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
	// ensureFirewall (round 24) opens TCP 853/8443 after a
	// healthy update and on helper boot; nil in unit tests.
	ensureFirewall func(ctx context.Context, cfg *InstanceConfig) error
	cfg            *InstanceConfig
	unit           string
	binaryPath     string
	shaRecord      string
	run            updateRunner
	healthWait     time.Duration
	sleep          func(time.Duration)
	now            func() time.Time
	// Round 29 health gate seams: localHealthProbe replaces
	// the real local DNS/handshake checks in tests;
	// healthRootCAs pins the CA pool for the local TLS
	// handshake (nil = system roots, the production path).
	localHealthProbe func(ctx context.Context, st *Status) error
	healthRootCAs    *x509.CertPool
}

func defaultUpdateRunner(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	prepareCommandKill(cmd, 30*time.Second)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "),
			err, strings.TrimSpace(string(out)))
	}
	return nil
}

var (
	// The root helper executes a checksum-verified COPY of the
	// installed binary from a root-only directory (the instance
	// dir is service-writable, so executing in place would let a
	// compromised agent swap the binary root runs). It passes
	// the real binary path + the root-owned checksum record via
	// these variables; both are strictly validated against the
	// instance unit so they cannot point elsewhere.
	binaryPathPattern = regexp.MustCompile(
		`^/opt/rmd-node-([a-z][a-z0-9-]{0,19})/bin/rmd-node$`)
	shaRecordPattern = regexp.MustCompile(
		`^/etc/rmd-node-([a-z][a-z0-9-]{0,19})/binary\.sha256$`)
)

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
	if override := os.Getenv("RMD_NODE_BINARY_PATH"); override != "" {
		m := binaryPathPattern.FindStringSubmatch(override)
		if m == nil || unit != "rmd-node-"+m[1]+".service" {
			return fmt.Errorf(
				"RMD_NODE_BINARY_PATH %q does not match unit %q",
				override, unit)
		}
		exe = override
	}
	shaRecord := os.Getenv("RMD_NODE_BINARY_SHA_RECORD")
	if shaRecord != "" {
		m := shaRecordPattern.FindStringSubmatch(shaRecord)
		if m == nil || unit != "rmd-node-"+m[1]+".service" {
			return fmt.Errorf(
				"RMD_NODE_BINARY_SHA_RECORD %q does not match unit %q",
				shaRecord, unit)
		}
	}
	a := &stagedUpdateApplier{
		ensureFirewall: EnsureTransportFirewall,
		cfg:            cfg, unit: unit, binaryPath: exe, shaRecord: shaRecord,
		run: defaultUpdateRunner, healthWait: 45 * time.Second,
		sleep: time.Sleep, now: time.Now,
	}
	return a.apply(context.Background())
}

// openTransportFirewall is best-effort at the update layer: a
// firewall failure never rolls back a healthy binary, but it is
// persisted by EnsureTransportFirewall and reported to the
// panel, and the public probe keeps ready honest.
func (a *stagedUpdateApplier) openTransportFirewall(ctx context.Context) {
	if a.ensureFirewall != nil {
		_ = a.ensureFirewall(ctx, a.cfg)
	}
}

func (a *stagedUpdateApplier) apply(ctx context.Context) error {
	if !updateUnitPattern.MatchString(a.unit) {
		return fmt.Errorf("update unit %q is not an rmd-node instance service", a.unit)
	}
	// One operation per instance at a time, shared with the
	// installer and the root helper: the same
	// /run/lock/rmd-node-<instance>.lock flock. The helper and
	// the installer hold it while exec'ing this applier and say
	// so via RMD_NODE_LOCK_HELD=1; a direct run takes it here.
	releaseInstance, err := acquireInstanceLock(a.unit)
	if err != nil {
		return err
	}
	defer releaseInstance()
	release, err := acquireApplyLock(a.cfg.DataDir, a.now())
	if err != nil {
		return err
	}
	defer release()
	// parkMeta moves a permanently-invalid staged meta aside
	// (round 16): the .path watcher fires on PathExists, so a
	// corrupt meta left in place re-ran this helper in a tight
	// failure loop forever. Parked as .failed it is inspectable,
	// the watcher goes quiet, and a fresh panel directive
	// re-stages cleanly (the agent rewrites a missing meta).
	parkMeta := func() {
		_ = os.Rename(a.cfg.stagedUpdateMeta(),
			a.cfg.stagedUpdateMeta()+".failed")
		_ = syncDir(a.cfg.DataDir)
	}
	metaRaw, err := readStateFileBounded(a.cfg.stagedUpdateMeta(), 64<<10)
	if err != nil {
		if os.IsNotExist(err) {
			// Helper boot / firewall request: no update staged,
			// but the exact DoT/DoH ports still get ensured so a
			// reboot or firewall reset self-heals.
			a.openTransportFirewall(ctx)
			return nil
		}
		// Oversized/non-regular/unreadable meta can never become
		// valid by retrying; park it instead of looping.
		parkMeta()
		return fmt.Errorf("read staged update metadata: %w; metadata parked as .failed", err)
	}
	var meta stagedUpdate
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		parkMeta()
		return fmt.Errorf("staged update metadata is corrupt and was parked as .failed; nothing changed: %w", err)
	}
	want := strings.ToLower(strings.TrimSpace(meta.SHA256))
	if _, ok := parseUpdateVersion(meta.Version); !ok || len(want) != 64 {
		parkMeta()
		return fmt.Errorf("staged update metadata is incomplete and was parked as .failed; nothing changed")
	}
	if _, err := hex.DecodeString(want); err != nil || meta.StagedAt < 0 || meta.IssuedAt < 0 {
		parkMeta()
		return fmt.Errorf("staged update metadata is corrupt and was parked as .failed; nothing changed")
	}
	if meta.StagedAt > a.now().Unix()+3600 {
		parkMeta()
		return fmt.Errorf("staged update metadata has a future staged_at and was parked as .failed; nothing changed")
	}
	staged := a.cfg.stagedUpdateBinary()
	got, err := fileSHA256(staged)
	if err != nil {
		if os.IsNotExist(err) {
			parkMeta()
			return fmt.Errorf("staged update binary is missing; metadata parked as .failed: %w", err)
		}
		return fmt.Errorf("read staged update binary: %w", err)
	}
	if got != want {
		parkMeta()
		return fmt.Errorf("staged update checksum mismatch; metadata parked as .failed, current binary untouched")
	}
	if err := checkELFArch(staged); err != nil {
		parkMeta()
		return fmt.Errorf("%w; metadata parked as .failed", err)
	}
	current, err := fileSHA256(a.binaryPath)
	if err != nil {
		return fmt.Errorf("read current binary: %w", err)
	}
	// expireStaged parks the metadata so the .path unit cannot
	// retry it, drops the staged binary, and records the
	// CURRENT binary as applied: a later directive for the same
	// old release then hits the anti-downgrade gate at staging
	// time instead of being staged and refused forever.
	expireStaged := func() {
		_ = os.Rename(a.cfg.stagedUpdateMeta(),
			a.cfg.stagedUpdateMeta()+".expired")
		_ = os.Remove(staged)
		if rv := runningVersion(); rv != "" {
			if _, ok := parseUpdateVersion(rv); ok {
				_ = a.recordApplied(stagedUpdate{
					Version: rv, SHA256: current,
					IssuedAt: meta.IssuedAt})
			}
		}
	}
	// Round 14: a power cut after the binary swap but before
	// the health verdict leaves the NEW binary installed, the
	// staged meta live and a "pending" line in the root
	// checksum record (written BEFORE the swap, see below).
	// That state is not a fresh staging: expiry/anti-downgrade
	// must not park it as applied/expired without health
	// proof -- it falls through to the current==want health
	// check, which records it applied only when healthy and
	// rolls back to .prev when not.
	_, pendingSHA := a.readBinarySHARecord()
	pendingSwap := current == want && pendingSHA == want
	// Stale staged update (e.g. keep-data reinstall months later)
	// must not apply: it may predate security fixes in the binary
	// installed since. 7-day window from staging; a missing
	// staged_at (0) is not a fresh staging either.
	if !pendingSwap &&
		(meta.StagedAt == 0 || a.now().Unix()-meta.StagedAt > 7*24*3600) {
		expireStaged()
		return fmt.Errorf("staged update %s expired (staged %d); refusing to apply", meta.Version, meta.StagedAt)
	}
	// Anti-downgrade at apply time (round 8): the old shape only
	// refused when the staged checksum ALSO mismatched, so a
	// correctly-checksummed OLDER binary sailed through and was
	// installed over the newer running one. Strictly older than
	// running is refused and expired; same version (identical
	// bytes = already applied below, different bytes = a repair
	// re-issue of the same release) still applies.
	if rv := runningVersion(); rv != "" && !pendingSwap {
		if _, ok := parseUpdateVersion(rv); ok &&
			updateVersionNewer(rv, meta.Version) {
			expireStaged()
			return fmt.Errorf("staged update %s is not newer than running %s; downgrade refused and staged update expired", meta.Version, rv)
		}
	}
	// The applied record is a second floor: a manual installer
	// update may have moved the binary past a staged directive
	// whose version still looks newer than a stale running
	// version string.
	if !pendingSwap {
		raw, err := readStateFileBounded(a.cfg.appliedUpdateMeta(), 64<<10)
		if err != nil && !os.IsNotExist(err) {
			// An unreadable/oversized/non-regular applied
			// record may hide the anti-downgrade floor;
			// refuse instead of silently skipping it.
			return fmt.Errorf("read applied update state: %w; nothing changed", err)
		}
		if err == nil {
			var applied stagedUpdate
			if err := json.Unmarshal(raw, &applied); err == nil &&
				applied.Version != "" &&
				updateVersionNewer(applied.Version, meta.Version) {
				expireStaged()
				return fmt.Errorf("staged update %s is not newer than applied %s; downgrade refused and staged update expired", meta.Version, applied.Version)
			}
		}
	}
	if current == want {
		// Round 13: identical bytes alone never record the
		// update as applied. After a failed rollback the
		// broken new binary is exactly current==want, and
		// the old shape recorded it applied without any
		// health proof. The running service must prove
		// health (active + fresh serving status reporting
		// this version); otherwise the issuance is parked
		// as failed and nothing is recorded applied.
		if !a.currentBinaryHealthy(ctx, meta.Version) {
			_ = a.cfg.recordFailedUpdate(meta)
			_ = os.Rename(a.cfg.stagedUpdateMeta(),
				a.cfg.stagedUpdateMeta()+".failed")
			if pendingSwap {
				// The swap landed but its health verdict
				// never did (power cut mid-update): the
				// new binary is installed and unhealthy,
				// so finish the interrupted operation --
				// roll back to the verified .prev the
				// applier snapshotted before the swap,
				// re-pin the record to it and prove the
				// old service healthy. Without this the
				// node stayed on the broken binary and
				// every later helper run wedged on the
				// checksum record.
				if rbErr := a.rollbackPendingSwap(ctx); rbErr != nil {
					return fmt.Errorf(
						"staged update %s was installed by an interrupted update and is not healthy; rollback to the previous binary did not complete: %w",
						meta.Version, rbErr)
				}
				return fmt.Errorf(
					"staged update %s was installed by an interrupted update, failed the health check and was rolled back to the previous binary",
					meta.Version)
			}
			return fmt.Errorf(
				"staged update %s is installed but the service is not healthy; not recording it as applied",
				meta.Version)
		}
		if err := a.recordBinarySHA(want); err != nil {
			return err
		}
		if err := a.recordApplied(meta); err != nil {
			return fmt.Errorf("record applied update: %w", err)
		}
		_ = os.Remove(staged)
		_ = os.Remove(a.cfg.stagedUpdateMeta())
		a.openTransportFirewall(ctx)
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
	// Round 14: pin BOTH checksums in the root record BEFORE
	// the swap -- line 1 the current binary, line 2
	// "pending:<new>". The old shape re-pinned only after a
	// healthy restart, so a power cut between swap and
	// verdict left the new binary beside the old record and
	// the root helper refused to execute anything as root:
	// health/rollback never ran and every later update
	// wedged the same way. With the pending line the helper
	// accepts either binary, this applier reaches the
	// health/rollback decision above, and the record is
	// collapsed back to one line by whichever verdict lands.
	if err := a.recordBinarySHAPending(current, want); err != nil {
		return fmt.Errorf("record pending binary checksum before swap: %w", err)
	}
	if err := copyFileAtomicVerified(staged, a.binaryPath, 0o755, want); err != nil {
		return fmt.Errorf("install staged binary: %w", err)
	}
	started := a.now()
	if err := a.restartAndCheck(ctx, started, meta.Version); err == nil {
		if err := a.recordBinarySHA(want); err != nil {
			return fmt.Errorf("update %s healthy but recording binary checksum failed: %w", meta.Version, err)
		}
		if err := a.recordApplied(meta); err != nil {
			return fmt.Errorf("update %s healthy but recording applied state failed: %w", meta.Version, err)
		}
		_ = os.Remove(staged)
		_ = os.Remove(a.cfg.stagedUpdateMeta())
		a.openTransportFirewall(ctx)
		return nil
	} else {
		healthErr := err
		// Record the failed issuance before anything else, so
		// the same directive can never be staged again — even if
		// the rollback itself struggles.
		if ferr := a.cfg.recordFailedUpdate(meta); ferr != nil {
			healthErr = fmt.Errorf("%v (also recording failed update: %w)", healthErr, ferr)
		}
		// Round 13: park the metadata as .failed NOW, before
		// any rollback step can fail. The old shape renamed
		// it only after a fully successful rollback, so a
		// failed rollback copy left the meta live with the
		// broken binary installed -- and the next attempt
		// saw current==want and recorded it applied.
		_ = os.Rename(a.cfg.stagedUpdateMeta(),
			a.cfg.stagedUpdateMeta()+".failed")
		if rbErr := copyFileAtomicVerified(prev, a.binaryPath, 0o755, current); rbErr != nil {
			return fmt.Errorf("update %s failed health check (%v) and rollback copy failed: %w",
				meta.Version, healthErr, rbErr)
		}
		if rbErr := a.recordBinarySHA(current); rbErr != nil {
			return fmt.Errorf("update %s failed health check (%v); rolled back but recording binary checksum failed: %w",
				meta.Version, healthErr, rbErr)
		}
		if rbErr := a.restartAndCheck(ctx, a.now(), ""); rbErr != nil {
			return fmt.Errorf("update %s failed health check (%v); rolled back but service still unhealthy: %w",
				meta.Version, healthErr, rbErr)
		}
		// Meta already parked as .failed above; staged files
		// stay for inspection. A fresh panel directive
		// re-stages it.
		return fmt.Errorf("update %s failed health check and was rolled back: %w",
			meta.Version, healthErr)
	}
}

// currentBinaryHealthy proves the already-installed binary
// is actually serving: unit active and a fresh status in a
// healthy state reporting the expected version. Used by
// the current==want path, which must not record applied
// on bytes alone (round 13).
func (a *stagedUpdateApplier) currentBinaryHealthy(
	ctx context.Context, expectVersion string) bool {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := a.run(rctx, "systemctl", "is-active", "--quiet", a.unit)
	cancel()
	if err != nil {
		return false
	}
	st, err := LoadStatus(a.cfg)
	if err != nil {
		return false
	}
	// Status must be recent (the daemon rewrites it every
	// heartbeat); a stale file proves nothing about now.
	if st.UpdatedAt < a.now().Unix()-600 {
		return false
	}
	switch st.State {
	case "serving", "disabled", "pending_approval",
		"unjoined", "offline", "joining":
	default:
		return false
	}
	if expectVersion != "" && !updateVersionMatchesStatus(expectVersion, st.Version) {
		return false
	}
	// Round 29: serving must be proven locally, not just
	// reported (local DNS answer + transport handshake or
	// fresh internal probe verdict).
	return a.localHealthOK(ctx, st)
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
	localProven := false
	for {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		activeErr := a.run(rctx, "systemctl", "is-active", "--quiet", a.unit)
		cancel()
		// Round 29: the local serving proof (DNS answer +
		// transport handshake / fresh probe verdict) runs
		// until it passes once inside the health window;
		// status freshness is still re-checked every round.
		if activeErr == nil && !localProven {
			if st, err := LoadStatus(a.cfg); err == nil &&
				st.UpdatedAt >= since.Unix()-2 && st.StartedAt >= since.Unix()-2 {
				hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
				localProven = a.localHealthOK(hctx, st)
				hcancel()
			}
		}
		if activeErr == nil && localProven && a.statusFresh(since, expectVersion) {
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
	if expectVersion != "" && !updateVersionMatchesStatus(expectVersion, st.Version) {
		return false
	}
	return true
}

// updateVersionMatchesStatus compares the directive version
// with the status file's display version (round 29
// prerelease): exact core+prerelease, except a release
// directive also matches a status display carrying only a
// channel suffix ("v1.0.79-stable" for v1.0.79). A prerelease
// directive never matches the plain release display.
func updateVersionMatchesStatus(expect, statusVersion string) bool {
	want := strings.TrimPrefix(strings.TrimSpace(expect), "v")
	got := strings.TrimPrefix(strings.TrimSpace(statusVersion), "v")
	if i := strings.IndexByte(want, '+'); i >= 0 {
		want = want[:i]
	}
	if i := strings.IndexByte(got, '+'); i >= 0 {
		got = got[:i]
	}
	if want == got {
		return true
	}
	if strings.Contains(want, "-") {
		return false
	}
	if i := strings.IndexByte(got, '-'); i >= 0 {
		return got[:i] == want
	}
	return false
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
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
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
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// acquireApplyLock takes the per-instance staged-update lock
// (O_EXCL lock file; no platform flock dependency). A lock left by
// a crashed applier is stolen only when it is provably stale:
// older than the current boot (power cut / reboot — the boot
// check must still apply a staged update) or older than 15
// minutes (the helper unit times out at 2400s; a staged apply
// itself is bounded by the 45s health wait plus restarts).
func acquireApplyLock(dataDir string, now time.Time) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dataDir, ".apply-update.lock")
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath,
			os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			token := fmt.Sprintf("%d %d\n", os.Getpid(), now.Unix())
			_, _ = f.WriteString(token)
			_ = f.Sync()
			_ = f.Close()
			_ = syncDir(dataDir)
			return func() {
				// Only remove OUR lock: if it was stolen as
				// stale and another applier holds it now,
				// deleting it would admit a third applier
				// concurrently with the second.
				if raw, err := readStateFileBounded(lockPath, 4096); err == nil &&
					string(raw) == token {
					_ = os.Remove(lockPath)
				}
			}, nil
		}
		if !os.IsExist(err) {
			return nil, fmt.Errorf("staged update lock: %w", err)
		}
		info, statErr := os.Stat(lockPath)
		if statErr != nil {
			continue
		}
		// Round 13: a lock with a future mtime (clock set
		// back, planted file) never aged out -- now.Sub
		// stayed negative and every apply was refused
		// forever. Far-future is corrupt, hence stale.
		stale := now.Sub(info.ModTime()) > 15*time.Minute ||
			info.ModTime().After(now.Add(5*time.Minute))
		if boot := bootTime(); !boot.IsZero() &&
			info.ModTime().Before(boot) {
			stale = true
		}
		if !stale {
			return nil, fmt.Errorf(
				"another staged update is already being applied")
		}
		_ = os.Remove(lockPath)
	}
	return nil, fmt.Errorf("another staged update is already being applied")
}

// bootTime reads btime from /proc/stat (Linux); zero elsewhere.
func bootTime() time.Time {
	raw, err := readStateFileBounded("/proc/stat", 1<<20)
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "btime ") {
			sec, err := strconv.ParseInt(
				strings.TrimSpace(line[len("btime "):]), 10, 64)
			if err == nil && sec > 0 {
				return time.Unix(sec, 0)
			}
		}
	}
	return time.Time{}
}

// readBinarySHARecord parses the root checksum record:
// line 1 is the pinned current binary, an optional line 2
// "pending:<sha>" is the staged binary an interrupted swap
// may already have installed (round 14). Malformed lines
// read as empty; the helper applies the same grammar.
func (a *stagedUpdateApplier) readBinarySHARecord() (string, string) {
	if a.shaRecord == "" {
		return "", ""
	}
	raw, err := readStateFileBounded(a.shaRecord, 4096)
	if err != nil {
		return "", ""
	}
	valid := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if len(s) != 64 {
			return ""
		}
		if _, err := hex.DecodeString(s); err != nil {
			return ""
		}
		return s
	}
	lines := strings.Split(string(raw), "\n")
	current := ""
	if len(lines) > 0 {
		current = valid(lines[0])
	}
	pending := ""
	if len(lines) > 1 {
		pending = valid(strings.TrimPrefix(
			strings.TrimSpace(lines[1]), "pending:"))
		if !strings.HasPrefix(strings.TrimSpace(lines[1]), "pending:") {
			pending = ""
		}
	}
	return current, pending
}

// recordBinarySHAPending writes the two-line record (current
// + pending) atomically before the swap. No-op without a
// record path (manual runs have no helper to wedge).
func (a *stagedUpdateApplier) recordBinarySHAPending(current, pending string) error {
	if a.shaRecord == "" {
		return nil
	}
	for _, sum := range []string{current, pending} {
		if len(sum) != 64 {
			return fmt.Errorf("refusing to record malformed binary checksum")
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return fmt.Errorf("refusing to record malformed binary checksum")
		}
	}
	return writeFileAtomic(a.shaRecord,
		[]byte(current+"\npending:"+pending+"\n"), 0o600)
}

// rollbackPendingSwap finishes an interrupted swap whose new
// binary proved unhealthy: restore the .prev snapshot taken
// before the swap (verified against the record's pinned
// current line when present), re-pin the record to it and
// prove the old service healthy.
func (a *stagedUpdateApplier) rollbackPendingSwap(ctx context.Context) error {
	prev := a.binaryPath + ".prev"
	if err := checkELFArch(prev); err != nil {
		return fmt.Errorf("previous binary backup is not usable: %w", err)
	}
	prevSum, err := fileSHA256(prev)
	if err != nil {
		return fmt.Errorf("read previous binary backup: %w", err)
	}
	if pinned, _ := a.readBinarySHARecord(); pinned != "" &&
		pinned != prevSum {
		return fmt.Errorf(
			"previous binary backup does not match the pinned checksum record; refusing to install it")
	}
	if err := copyFileAtomicVerified(prev, a.binaryPath, 0o755, prevSum); err != nil {
		return fmt.Errorf("restore previous binary: %w", err)
	}
	if err := a.recordBinarySHA(prevSum); err != nil {
		return fmt.Errorf("rolled back but recording binary checksum failed: %w", err)
	}
	if err := a.restartAndCheck(ctx, a.now(), ""); err != nil {
		return fmt.Errorf("rolled back but service still unhealthy: %w", err)
	}
	return nil
}

// recordBinarySHA pins the checksum of the binary now installed
// (new version after a healthy update, previous after rollback)
// in the root-owned record the helper verifies before executing
// a copy of it as root. No-op when no record path was passed
// (manual runs).
func (a *stagedUpdateApplier) recordBinarySHA(sum string) error {
	if a.shaRecord == "" {
		return nil
	}
	if len(sum) != 64 {
		return fmt.Errorf("refusing to record malformed binary checksum")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return fmt.Errorf("refusing to record malformed binary checksum")
	}
	return writeFileAtomic(a.shaRecord, []byte(sum+"\n"), 0o600)
}

// acquireInstanceLock takes the shared per-instance flock
// (/run/lock/rmd-node-<instance>.lock) the node installer and
// the root update helper also hold, so installer update /
// restart / uninstall and staged-update application can never
// interleave on one instance. RMD_NODE_LOCK_HELD=1 means the
// parent (helper/installer) already holds it.
func acquireInstanceLock(unit string) (func(), error) {
	if os.Getenv("RMD_NODE_LOCK_HELD") == "1" {
		return func() {}, nil
	}
	name := strings.TrimSuffix(strings.TrimPrefix(unit, "rmd-node-"), ".service")
	if name == "" || name == unit ||
		strings.ContainsAny(name, "/\\") {
		return nil, fmt.Errorf("cannot derive instance lock from unit %q", unit)
	}
	dir := os.Getenv("RMD_NODE_LOCK_DIR")
	if dir == "" {
		dir = "/run/lock"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("instance lock dir: %w", err)
	}
	path := filepath.Join(dir, "rmd-node-"+name+".lock")
	f, err := openInstanceLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("instance lock %s: %w", path, err)
	}
	if err := verifyInstanceLockFile(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(
			"another installer/update operation is running for instance %s", name)
	}
	return func() {
		unlockFile(f)
		_ = f.Close()
	}, nil
}

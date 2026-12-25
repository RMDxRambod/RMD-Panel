package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whiteprivatedns/internal/version"
)

// Reinstall --new-token (node rotate-credential): every APPROVED
// panel connection of this instance gets a fresh credential from
// its own panel for the SAME gateway — same instance_id, node name,
// users, registered IPs, usage, quota and remaining time, no join
// code and no re-approval. Connections that never joined or are
// still pending approval have no final token to rotate; they are
// left exactly as they are and reported by name (approval mints
// their final credential as before).
//
// All-or-nothing as far as the panel protocol allows:
//  1. local checks for every connection (credential, identity key,
//     instance_id, panel origin) before any panel is contacted;
//  2. prepare on every panel (old credential stays valid as
//     "previous"); any failure aborts the prepared ones and no
//     file has changed — the old token keeps working;
//  3. atomic credential-file replacement for every connection;
//     a write failure restores the written files and aborts;
//  4. commit on every panel (old credential dies). A commit whose
//     outcome is unknown keeps the NEW credential file (it is the
//     panel's final credential, so the node cannot lock itself
//     out) and reports ErrRotationCommittedUnverified instead of
//     pretending a rollback happened.
//
// The installer stops the service before running this and restarts
// it afterwards, so the running agent never heartbeats with a
// credential that is being replaced. Raw credentials are never
// printed or logged.
var ErrRotationCommittedUnverified = errors.New("credential rotation committed panel-side but could not be fully verified")

// ErrRotationRestoreFailed (round 17): the panel ABORTED the
// rotation (the new credential is dead panel-side, the old one is
// the valid one) but the old credential file could not be put
// back, so the file on disk holds the invalidated new token.
// This must never be reported as ErrRotationCommittedUnverified
// (exit 3 tells the installer "the file on disk is the valid
// token, keep it" — the exact opposite, and the node locks
// itself out). Exit 1 lets the installer restore its snapshot,
// which holds the still-valid old token.
var ErrRotationRestoreFailed = errors.New("credential rotation aborted panel-side but the old credential file could not be restored")

// Test seams for the restore paths (round 17): a store failure
// after a successful abort is exactly the lockout shape.
var (
	rotateStoreCredential = storeCredential
	rotateRenameFile      = os.Rename
)

type RotateResult struct {
	Rotated []string // connection labels whose token is new and committed
	Skipped []string // connection labels left untouched (unjoined/pending)
}

type rotateTarget struct {
	conn       *panelConnection
	label      string
	cred       *Credential
	instanceID string
	identity   *nodeIdentity
	req        RotateCredentialRequest
	prepared   *RotateCredentialResponse
	written    bool
	committed  bool
	backupPath string // pre-written old credential (round 17)
}

// restoreOldCredential puts the old credential file back. The
// backup was written BEFORE the new file, so restoring is a
// same-directory rename — metadata only, it succeeds even when
// the disk is full and a fresh storeCredential write cannot
// (the round-17 lockout: abort succeeded panel-side, the store
// of the old token failed, and the invalidated new token stayed
// on disk). Falls back to a plain store when no backup exists.
func (t *rotateTarget) restoreOldCredential() error {
	if t.backupPath != "" {
		if err := rotateRenameFile(t.backupPath, t.conn.cfg.CredentialFile); err == nil {
			t.backupPath = ""
			t.written = false
			return syncDir(filepath.Dir(t.conn.cfg.CredentialFile))
		}
	}
	if err := rotateStoreCredential(t.conn.cfg.CredentialFile, t.cred); err != nil {
		return err
	}
	t.written = false
	if t.backupPath != "" {
		_ = os.Remove(t.backupPath)
		_ = syncDir(filepath.Dir(t.backupPath))
		t.backupPath = ""
	}
	return nil
}

// dropBackup removes the pre-written old credential once the new
// one is committed panel-side, so no copy of the (now dead) old
// token lingers on disk.
func (t *rotateTarget) dropBackup() {
	if t.backupPath == "" {
		return
	}
	_ = os.Remove(t.backupPath)
	_ = syncDir(filepath.Dir(t.backupPath))
	t.backupPath = ""
}

func rotateRefusalFa(err error) string {
	var refusal *RotateRefusal
	if errors.As(err, &refusal) {
		switch refusal.Code {
		case "credential_rotation_not_approved":
			return "این نود هنوز در پنل خودش تأیید نشده است؛ توکن جدید فقط برای نود تأییدشده صادر می‌شود و اول باید در پنل تأیید شود"
		case "invalid_gateway_credential":
			return "توکن فعلی این نود در پنل خودش معتبر نیست؛ صدور توکن جدید ممکن نشد"
		case "invalid_node_signature", "instance_mismatch", "gateway_mismatch":
			return "هویت این نود با ثبت پنل خودش نمی‌خواند؛ صدور توکن جدید ممکن نشد"
		case "credential_rotation_unavailable", "credential_rotation_not_committed":
			return "چرخش توکن این نود در پنل خودش در وضعیت قابل ادامه نیست؛ کمی بعد دوباره تلاش کنید"
		default:
			if refusal.HTTPCode == 404 || refusal.Code == "unreadable_response" {
				return "پنل این نود هنوز صدور توکن جدید در نصب مجدد را پشتیبانی نمی‌کند؛ اول پنل باید به نسخهٔ دارای این قابلیت به‌روز شود"
			}
			return fmt.Sprintf("پنل این نود صدور توکن جدید را رد کرد (HTTP %d)", refusal.HTTPCode)
		}
	}
	return "پنل این نود در دسترس نیست یا پاسخ نداد؛ اتصال سرور نود به پنل خودش را بررسی کنید"
}

// loadExistingInstanceID is loadOrCreateIdentity without the create:
// rotation must present the identity the panel already approved,
// never mint a fresh one.
func loadExistingInstanceID(cfg *InstanceConfig) (string, error) {
	if cfg.InstanceID != "" {
		return cfg.InstanceID, nil
	}
	path := filepath.Join(cfg.DataDir, "identity.json")
	var id identity
	if err := readJSONFileBounded(path, &id, 64<<10); err != nil {
		return "", fmt.Errorf("فایل هویت نود (%s) خوانده نشد؛ توکن جدید صادر نشد و چیزی تغییر نکرد", path)
	}
	if !validInstanceID(id.InstanceID) {
		return "", fmt.Errorf("فایل هویت نود (%s) خراب است؛ توکن جدید صادر نشد و چیزی تغییر نکرد", path)
	}
	return id.InstanceID, nil
}

// prepareRotateTargets collects the connections to rotate.
// onlyPanel scopes the rotation to one named connection (panel-
// requested reinstall on a multi-panel gateway: the requesting
// customer's token rotates, every other customer's connection is
// left exactly as it is). "" rotates every approved connection
// (the manual reinstall --new-token CLI shape).
func prepareRotateTargets(cfg *InstanceConfig, onlyPanel string) ([]*rotateTarget, []string, error) {
	agent := &Agent{cfg: cfg}
	conns := buildConnections(agent, cfg, newCentralClient(cfg.PanelURL))
	var targets []*rotateTarget
	var skipped []string
	found := onlyPanel == ""
	for _, conn := range conns {
		if onlyPanel != "" && conn.name != onlyPanel {
			continue
		}
		found = true
		label := conn.label()
		cred, err := loadCredential(conn.cfg.CredentialFile)
		if err != nil {
			return nil, nil, fmt.Errorf("اتصال «%s»: credential خوانده نشد (%v)؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label, err)
		}
		if cred == nil || !cred.IsApproved() {
			if onlyPanel != "" {
				return nil, nil, fmt.Errorf("اتصال «%s» هنوز وصل و در پنل خودش تأیید نشده است؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
			}
			skipped = append(skipped, label)
			continue
		}
		instanceID, err := loadExistingInstanceID(conn.cfg)
		if err != nil {
			return nil, nil, fmt.Errorf("اتصال «%s»: %w", label, err)
		}
		if cred.InstanceID != "" && cred.InstanceID != instanceID {
			return nil, nil, fmt.Errorf("اتصال «%s»: credential متعلق به هویت دیگری است؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
		}
		keyPath := filepath.Join(conn.cfg.DataDir, "node-key.pem")
		if _, err := os.Stat(keyPath); err != nil {
			return nil, nil, fmt.Errorf("اتصال «%s»: کلید هویت نود پیدا نشد؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
		}
		identity, err := loadOrCreateNodeIdentity(conn.cfg, instanceID)
		if err != nil {
			return nil, nil, fmt.Errorf("اتصال «%s»: کلید هویت نود خوانده نشد (%v)؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label, err)
		}
		if cred.KeyFingerprint != "" && cred.KeyFingerprint != identity.fingerprint {
			return nil, nil, fmt.Errorf("اتصال «%s»: کلید هویت نود با کلید تأییدشده در پنل نمی‌خواند؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
		}
		origin := NormalizePanelOrigin(conn.cfg.PanelURL)
		if err := validateBaseURL(origin); err != nil {
			return nil, nil, fmt.Errorf("اتصال «%s»: آدرس پنل خودش معتبر نیست؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
		}
		if cred.PanelURL != "" && NormalizePanelOrigin(cred.PanelURL) != origin {
			return nil, nil, fmt.Errorf("اتصال «%s»: credential متعلق به پنل دیگری است؛ توکن جدید صادر نشد و چیزی تغییر نکرد", label)
		}
		conn.client.setIdentity(identity)
		targets = append(targets, &rotateTarget{
			conn: conn, label: label, cred: cred,
			instanceID: instanceID, identity: identity,
			req: RotateCredentialRequest{
				InstanceID: instanceID,
				NodeID:     cred.NodeID,
				GatewayID:  cred.NodeID,
				Name:       cfg.Name,
				Version:    version.Display(),
			},
		})
	}
	if !found {
		return nil, nil, fmt.Errorf("اتصال «%s» روی این نود پیدا نشد؛ توکن جدید صادر نشد و چیزی تغییر نکرد", onlyPanel)
	}
	return targets, skipped, nil
}

// abortPrepared best-effort rolls prepared rotations back panel-side.
// A failed abort never locks the node out: the old credential stays
// valid as "previous" and the agent's next heartbeat with it is
// handed the pending new credential and adopts it.
func abortPrepared(ctx context.Context, targets []*rotateTarget) {
	for _, t := range targets {
		if t.prepared == nil || t.committed {
			continue
		}
		_, _ = t.conn.client.RotateCredentialAbort(ctx, t.cred.Credential, t.req)
		t.prepared = nil
	}
}

// RotateCredentials runs the whole rotation for one instance config.
func RotateCredentials(ctx context.Context, cfg *InstanceConfig, stdout io.Writer) (*RotateResult, error) {
	return rotateCredentials(ctx, cfg, stdout, "")
}

// RotateCredentialsForPanel rotates only the named connection
// (panel-requested reinstall --new-token on a shared gateway).
func RotateCredentialsForPanel(ctx context.Context, cfg *InstanceConfig, stdout io.Writer, panel string) (*RotateResult, error) {
	return rotateCredentials(ctx, cfg, stdout, panel)
}

func rotateCredentials(ctx context.Context, cfg *InstanceConfig, stdout io.Writer, onlyPanel string) (*RotateResult, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	targets, skipped, err := prepareRotateTargets(cfg, onlyPanel)
	if err != nil {
		return nil, err
	}
	result := &RotateResult{Skipped: skipped}
	if len(targets) == 0 {
		return nil, fmt.Errorf("هیچ اتصال تأییدشده‌ای روی این نود نیست که توکنش عوض شود؛ نود اول باید به پنل خودش وصل و در آن تأیید شده باشد. چیزی تغییر نکرد")
	}

	// Phase 1: prepare everywhere. No file changes yet.
	for _, t := range targets {
		resp, err := t.conn.client.RotateCredentialPrepare(ctx, t.cred, t.req)
		if err != nil {
			var refusal *RotateRefusal
			if !errors.As(err, &refusal) {
				// Transport failure: prepare is idempotent
				// panel-side, one retry is safe.
				resp, err = t.conn.client.RotateCredentialPrepare(ctx, t.cred, t.req)
			}
		}
		if err != nil {
			abortPrepared(ctx, targets)
			return nil, fmt.Errorf("اتصال «%s»: %s. توکن قبلی سالم ماند و نود با همان توکن قبلی وصل می‌شود؛ چیزی قفل نشد", t.label, rotateRefusalFa(err))
		}
		if resp.NodeID != "" && t.cred.NodeID != "" && resp.NodeID != t.cred.NodeID {
			abortPrepared(ctx, targets)
			return nil, fmt.Errorf("اتصال «%s»: پاسخ پنل متعلق به نود دیگری بود؛ توکن جدید صادر نشد و توکن قبلی سالم ماند", t.label)
		}
		t.prepared = resp
	}

	// Phase 1.5 (round 17): pre-write every old credential as a
	// same-directory backup BEFORE any file is replaced, so a
	// later restore is a rename (works on a full disk) instead of
	// a fresh write that can fail after the panel already
	// aborted/committed. A backup that cannot be written aborts
	// the whole rotation with nothing changed.
	for _, t := range targets {
		backup := t.conn.cfg.CredentialFile + ".rotate-prev"
		if err := rotateStoreCredential(backup, t.cred); err != nil {
			for _, done := range targets {
				done.dropBackup()
			}
			abortPrepared(ctx, targets)
			return nil, fmt.Errorf("اتصال «%s»: نسخهٔ پشتیبان توکن قبلی نوشته نشد (%v)؛ چرخش شروع نشد و توکن قبلی سالم ماند", t.label, err)
		}
		t.backupPath = backup
	}

	// Phase 2: replace every credential file atomically.
	for _, t := range targets {
		next := *t.cred
		next.Credential = t.prepared.Credential
		next.Pending = false
		next.Approved = true
		next.InstanceID = t.instanceID
		next.PanelURL = NormalizePanelOrigin(t.conn.cfg.PanelURL)
		next.KeyFingerprint = t.identity.fingerprint
		if strings.TrimSpace(t.prepared.PublicIP) != "" {
			next.PublicIP = t.prepared.PublicIP
		}
		if strings.TrimSpace(t.prepared.Domain) != "" {
			next.Domain = t.prepared.Domain
		}
		if err := rotateStoreCredential(t.conn.cfg.CredentialFile, &next); err != nil {
			// Restore every file that may have been replaced —
			// including THIS one: a store can fail after its
			// rename landed (chmod/dir-sync), leaving the new
			// token on disk, and aborting that connection
			// panel-side would invalidate the only token the
			// file holds. If a restore itself fails, that file
			// holds the panel's prepared credential and must
			// NOT be aborted panel-side.
			restoreFailed := false
			for _, done := range targets {
				if !done.written && done != t {
					continue
				}
				if rerr := done.restoreOldCredential(); rerr != nil {
					restoreFailed = true
					done.committed = true // keep panel state as-is
				}
			}
			for _, done := range targets {
				if !done.written && !done.committed {
					done.dropBackup()
				}
			}
			abortPrepared(ctx, targets)
			if restoreFailed {
				return result, fmt.Errorf("%w: نوشتن توکن جدید اتصال «%s» ناموفق بود و برگرداندن فایل قبلی هم کامل نشد؛ فایل فعلی همان توکن آماده‌شدهٔ پنل است و نود با همان وصل می‌شود، ولی وضعیت را با پشتیبانی بررسی کنید", ErrRotationCommittedUnverified, t.label)
			}
			return nil, fmt.Errorf("اتصال «%s»: توکن جدید روی دیسک نوشته نشد (%v)؛ چرخش برگردانده شد و توکن قبلی سالم ماند", t.label, err)
		}
		t.written = true
	}

	// Phase 3: commit everywhere; the old credential dies here.
	var unverified []string
	var restored []string
	var restoreFailed []string
	for _, t := range targets {
		_, err := t.conn.client.RotateCredentialCommit(ctx, t.prepared.Credential, t.req)
		if err != nil {
			var refusal *RotateRefusal
			if !errors.As(err, &refusal) {
				_, err = t.conn.client.RotateCredentialCommit(ctx, t.prepared.Credential, t.req)
			}
		}
		if err == nil {
			t.committed = true
			t.dropBackup()
			result.Rotated = append(result.Rotated, t.label)
			continue
		}
		// Commit outcome unknown or refused: try to abort. If the
		// panel says already committed, it did commit. If abort
		// succeeds, restore the old file — this connection keeps
		// its old token while already-committed ones keep their
		// new token; either way nobody is locked out.
		_, abortErr := t.conn.client.RotateCredentialAbort(ctx, t.prepared.Credential, t.req)
		var abortRefusal *RotateRefusal
		switch {
		case abortErr == nil:
			// Round 17: the abort KILLED the new token
			// panel-side; the old token is the valid one.
			// Restoring its file is a pre-written-backup
			// rename. If even that fails, the file on disk
			// holds a dead token — that is
			// ErrRotationRestoreFailed (exit 1, installer
			// snapshot restore brings the valid old token
			// back), never the exit-3 "file on disk is
			// valid" claim.
			if rerr := t.restoreOldCredential(); rerr != nil {
				restoreFailed = append(restoreFailed, t.label)
			} else {
				restored = append(restored, t.label)
			}
		case errors.As(abortErr, &abortRefusal) &&
			abortRefusal.Code == "credential_rotation_already_committed":
			t.committed = true
			t.dropBackup()
			result.Rotated = append(result.Rotated, t.label)
		default:
			// Panel unreachable: the new credential file stays;
			// it is the panel's final credential and the first
			// heartbeat with it finishes the commit panel-side.
			t.dropBackup()
			unverified = append(unverified, t.label)
		}
	}
	for _, label := range result.Rotated {
		fmt.Fprintf(stdout, "توکن جدید اتصال «%s» صادر و نصب شد؛ توکن قبلی آن باطل شد.\n", label)
	}
	for _, label := range skipped {
		fmt.Fprintf(stdout, "اتصال «%s» هنوز وصل/تأیید نشده است؛ توکنی برای عوض‌کردن نداشت و دست نخورد.\n", label)
	}
	if len(restoreFailed) > 0 && len(result.Rotated) == 0 && len(unverified) == 0 {
		return result, fmt.Errorf("%w: چرخش توکن اتصال‌های %s در پنل لغو شد و توکن قبلی معتبر ماند، ولی فایل توکن قبلی روی دیسک برگردانده نشد و فایل فعلی توکن باطل‌شده را دارد؛ برگرداندن اسنپ‌شات نصب مجدد یا پشتیبانی لازم است و نود تا آن موقع با این فایل وصل نمی‌شود", ErrRotationRestoreFailed, strings.Join(restoreFailed, "، "))
	}
	if len(restoreFailed) > 0 {
		// Mixed with committed/unverified connections: an
		// installer snapshot rollback would resurrect the DEAD
		// old tokens of the committed ones, so keep the data
		// (exit 3) and name the locked connections honestly —
		// their .rotate-prev backup holds the valid old token.
		return result, fmt.Errorf("%w: چرخش بعضی اتصال‌ها نهایی شد، ولی اتصال‌های %s در پنل لغو شدند و فایل توکن قبلی‌شان برگردانده نشد و فایل فعلی‌شان توکن باطل‌شده دارد؛ نسخهٔ پشتیبان توکن معتبر قبلی کنار فایل credential آن‌ها مانده و بازیابی با پشتیبانی لازم است", ErrRotationCommittedUnverified, strings.Join(restoreFailed, "، "))
	}
	if len(unverified) > 0 {
		return result, fmt.Errorf("%w: تأیید نهایی چرخش توکن اتصال‌های %s از پنل گرفته نشد؛ فایل توکن فعلی همان توکن معتبر پنل است و نود با همان وصل می‌شود و قفل نمی‌شود", ErrRotationCommittedUnverified, strings.Join(unverified, "، "))
	}
	if len(restored) > 0 {
		if len(result.Rotated) == 0 {
			// Nothing rotated: every connection is back on
			// its old, still-valid token. A plain failure
			// (exit 1) so the installer rolls the reinstall
			// back instead of keeping it under the false
			// exit-3 claim that a new token is installed.
			return nil, fmt.Errorf("چرخش توکن اتصال‌های %s در پنل نهایی نشد و لغو شد؛ توکن قبلی برگشت و سالم ماند و نود با همان توکن قبلی وصل می‌شود", strings.Join(restored, "، "))
		}
		// Mixed: committed connections keep their new token,
		// restored ones keep their old token; both are valid
		// panel-side, but the rotation did not fully land.
		return result, fmt.Errorf("%w: چرخش توکن بعضی اتصال‌ها نهایی شد و اتصال‌های %s به توکن قبلی معتبر خود برگشتند؛ هیچ اتصالی قفل نشد، ولی وضعیت را با پشتیبانی بررسی کنید", ErrRotationCommittedUnverified, strings.Join(restored, "، "))
	}
	return result, nil
}

// RotateCredentialsCLI is the `node rotate-credential` entry point:
// exit 0 = every approved connection rotated and committed,
// exit 1 = nothing rotated, or the panel aborted but the old
// file could not be restored (old token is the valid one; the
// installer's snapshot restore is the recovery), exit 3 = rotation
// committed panel-side but not fully verified (new token file is
// the valid one; never restore the old credential over it).
func RotateCredentialsCLI(cfg *InstanceConfig, stdout, stderr io.Writer, onlyPanel string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	_, err := rotateCredentials(ctx, cfg, stdout, onlyPanel)
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "چرخش توکن نود:", err)
	if errors.Is(err, ErrRotationCommittedUnverified) {
		return 3
	}
	return 1
}

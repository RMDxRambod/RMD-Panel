import { App, Button, Card, Collapse, Input, InputNumber, Space, Switch, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, downloadBlob, friendlyApiError, getToken, post, request, throwIf401 } from '../../../api/client'
import { fmtNum, fmtUnixDateTime, localeNumberParserProps } from '../../../lib/locale'
import { useSeedOnStoredChange } from '../../../lib/panel'
import ReauthModal, { type Reauth } from '../../../components/ReauthModal'
import { LoadError } from '../../../components/ui'

type Snapshot = { id: string; created_at: number; size_bytes: number }

// Encrypted backup + Telegram backup bot (Settings > Backup).
export default function BackupSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message, modal } = App.useApp()
  const qc = useQueryClient()

  const backupBot = useQuery({
    queryKey: ['backup-bot'],
    queryFn: () =>
      request<{
        enabled: boolean
        has_token: boolean
        token_masked?: string
        recipient?: string
        recipient_override?: string
        manager_connected?: boolean
        interval_hours: number
        has_passphrase: boolean
        last_ok: boolean
        last_error?: string
      }>('/api/settings/backup-bot'),
  })
  // Pre-restore snapshots: every restore first stores the state it
  // is about to overwrite; each snapshot stays listed here (id +
  // time) until the operator confirms/dismisses it.
  const snapshots = useQuery({
    queryKey: ['backup-snapshots'],
    queryFn: () => request<{ snapshots: Snapshot[] }>('/api/settings/backup/snapshots'),
  })
  const [snapshotPass, setSnapshotPass] = useState('')
  const [snapshotBusy, setSnapshotBusy] = useState('')
  const [backupPass, setBackupPass] = useState('')
  const [restorePass, setRestorePass] = useState('')
  const [bbToken, setBbToken] = useState('')
  const [bbRecipient, setBbRecipient] = useState('')
  const [bbInterval, setBbInterval] = useState(24)
  const [bbPass, setBbPass] = useState('')
  useSeedOnStoredChange(
    backupBot.data
      ? { recipient: backupBot.data.recipient_override ?? '', interval: backupBot.data.interval_hours ?? 24 }
      : {},
    (key, value) => (key === 'recipient' ? setBbRecipient(value) : setBbInterval(value)),
    (key) => (key === 'recipient' ? bbRecipient : bbInterval),
  )
  const [exportBusy, setExportBusy] = useState(false)
  // Every backup action is sensitive server-side (current_password +
  // TOTP when on); the pending action waits here for ReauthModal.
  const [reauthFor, setReauthFor] = useState<{
    title: string
    danger?: boolean
    run: (r: Reauth) => Promise<void>
  } | null>(null)
  const askReauth = (title: string, run: (r: Reauth) => Promise<void>, danger = false) =>
    setReauthFor({ title, run, danger })
  const sendNow = useMutation({
    mutationFn: (r: Reauth) => post('/api/settings/backup-bot/send', { ...r }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['backup-bot'] })
      void message.success(L('Done', 'انجام شد'))
    },
    // Errors surface inside ReauthModal.
  })
  const backupAct = useMutation({
    mutationFn: async (fn: () => Promise<unknown>) => fn(),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['backup-bot'] })
      void message.success(L('Done', 'انجام شد'))
    },
  })

  // POST that answers with an encrypted archive file (backup export
  // and snapshot download share the error handling).
  const postDownload = async (path: string, body: unknown, filename: string) => {
    const res = await fetch(api(path), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
      body: JSON.stringify(body),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => null)
      const raw = typeof errBody?.error === 'string' ? errBody.error : ''
      // Wrong reauth password is a 401 too, but the session is
      // alive — only a plain 401 announces an expired session.
      if (res.status === 401 && !/reauth/i.test(raw)) throwIf401(res)
      throw new Error(friendlyApiError(raw, res.status))
    }
    // A 200 with a JSON/HTML body is an error page, not a backup:
    // never save it as .enc and call it a download.
    const type = res.headers.get('content-type') ?? ''
    if (type.includes('application/json') || type.includes('text/html')) {
      const errBody = await res.json().catch(() => null)
      throw new Error(friendlyApiError(errBody?.error ?? '', res.status))
    }
    const blob = await res.blob()
    if (blob.size === 0) throw new Error(L('Backup download failed', 'دانلود بکاپ انجام نشد'))
    downloadBlob(blob, filename)
  }
  const exportBackup = async (r: Reauth) => {
    if (exportBusy) return
    setExportBusy(true)
    try {
      await postDownload('/api/settings/backup/export', { passphrase: backupPass, ...r }, 'rmd-panel-backup.enc')
      setBackupPass('')
    } finally {
      setExportBusy(false)
    }
  }

  // Snapshot actions are sensitive server-side too (reauth on every
  // POST); restore/confirm additionally ask a dangerous confirm
  // first, naming the exact snapshot.
  const snapshotLabel = (s: Snapshot) => `${fmtUnixDateTime(fa, s.created_at)} · ${s.id}`
  const downloadSnapshot = (s: Snapshot) => {
    if (snapshotBusy) return
    askReauth(L('Download snapshot', 'دانلود اسنپ‌شات'), async (r) => {
      setSnapshotBusy(`${s.id}:download`)
      try {
        await postDownload('/api/settings/backup/snapshots/download', { id: s.id, ...r }, `rmd-pre-restore-${s.id}.enc`)
      } finally {
        setSnapshotBusy('')
      }
    })
  }
  const restoreSnapshot = (s: Snapshot) => {
    if (snapshotBusy) return
    if (snapshotPass.length < 10) {
      void message.error(L('Snapshot passphrase must be at least 10 characters', 'رمز اسنپ‌شات باید حداقل ۱۰ نویسه باشد'))
      return
    }
    const passphrase = snapshotPass
    modal.confirm({
      title: L('Restore this snapshot?', 'این اسنپ‌شات بازیابی شود؟'),
      content: L(
        `Snapshot ${snapshotLabel(s)} will overwrite the current panel data (users, resellers, settings). The current state is snapshotted first, so this stays reversible until that new snapshot is confirmed.`,
        `اسنپ‌شات ${snapshotLabel(s)} روی داده‌های فعلی پنل (کاربران، نماینده‌ها، تنظیمات) نوشته می‌شود. از وضعیت فعلی اول اسنپ‌شات گرفته می‌شود تا تا وقتی آن اسنپ‌شات تازه تأیید نشده، برگشت‌پذیر بماند.`,
      ),
      okText: L('Yes, restore and overwrite', 'بله، بازیابی و جایگزین کن'),
      okButtonProps: { danger: true },
      cancelText: L('Cancel', 'انصراف'),
      onOk: () => {
        askReauth(
          L('Restore this snapshot?', 'این اسنپ‌شات بازیابی شود؟'),
          async (r) => {
            setSnapshotBusy(`${s.id}:restore`)
            try {
              await post('/api/settings/backup/snapshots/restore', { id: s.id, passphrase, ...r })
              setSnapshotPass('')
              // Restored data replaces everything wholesale, and the
              // restore appended a fresh snapshot of the old state.
              await qc.invalidateQueries()
              void message.success(L('Snapshot restored. Panel data was replaced; sign in again if asked.', 'اسنپ‌شات بازیابی شد و داده‌های پنل جایگزین شدند؛ اگر خواسته شد دوباره وارد شوید.'))
            } finally {
              setSnapshotBusy('')
            }
          },
          true,
        )
      },
    })
  }
  const confirmSnapshot = (s: Snapshot) => {
    if (snapshotBusy) return
    modal.confirm({
      title: L('Confirm and delete this snapshot?', 'این اسنپ‌شات تأیید و حذف شود؟'),
      content: L(
        `Snapshot ${snapshotLabel(s)} will be deleted for good. After this, the restore it guarded can no longer be rolled back with it.`,
        `اسنپ‌شات ${snapshotLabel(s)} برای همیشه حذف می‌شود و دیگر نمی‌شود با آن، بازیابی‌ای را که نگهش داشته بود برگرداند.`,
      ),
      okText: L('Yes, confirm and delete', 'بله، تأیید و حذف کن'),
      okButtonProps: { danger: true },
      cancelText: L('Cancel', 'انصراف'),
      onOk: () => {
        askReauth(
          L('Confirm and delete this snapshot?', 'این اسنپ‌شات تأیید و حذف شود؟'),
          async (r) => {
            setSnapshotBusy(`${s.id}:confirm`)
            try {
              const out = await post<{ confirmed: boolean; snapshots: Snapshot[] }>(
                '/api/settings/backup/snapshots/confirm', { id: s.id, ...r })
              qc.setQueryData(['backup-snapshots'], { snapshots: out.snapshots ?? [] })
              void message.success(L('Snapshot confirmed and deleted', 'اسنپ‌شات تأیید و حذف شد'))
            } finally {
              setSnapshotBusy('')
            }
          },
          true,
        )
      },
    })
  }
  const restoreFileInput = useRef<HTMLInputElement>(null)
  const clearRestoreInputs = () => {
    setRestorePass('')
    if (restoreFileInput.current) restoreFileInput.current.value = ''
  }
  const restore = useMutation({
    mutationFn: async ({ file, passphrase, reauth }: { file: File; passphrase: string; reauth: Reauth }) => {
      if (file.size > 32 * 1024 * 1024) {
        throw new Error(L('Backup file is too large (max 32 MiB)', 'فایل بکاپ بیش از حد بزرگ است (حداکثر ۳۲ مگابایت)'))
      }
      let archive: unknown
      try {
        archive = JSON.parse(await file.text())
      } catch {
        throw new Error(L('This file is not a valid backup', 'این فایل بکاپ معتبری نیست'))
      }
      return post<{ note: string }>('/api/settings/backup/restore', { passphrase, archive, ...reauth })
    },
    onSuccess: async () => {
      // Restored data replaces users/resellers/settings wholesale:
      // every cached query is stale now, not just this card's.
      await qc.invalidateQueries()
      void message.success(L('Backup restored. Panel data was replaced; sign in again if asked.', 'بکاپ بازیابی شد و داده‌های پنل جایگزین شدند؛ اگر خواسته شد دوباره وارد شوید.'))
    },
    // Errors surface inside ReauthModal; the stashed file/passphrase
    // in the pending action let a wrong password be retried.
    // Whatever the outcome, the chosen file and passphrase do not linger.
    onSettled: clearRestoreInputs,
  })
  // Restoring overwrites the panel's data, so picking a file only
  // stashes it and asks first — nothing is sent until the admin
  // confirms, naming the exact file.
  const confirmRestore = (file: File) => {
    if (restorePass.length < 10) {
      void message.error(L('Restore passphrase must be at least 10 characters', 'رمز بازیابی باید حداقل ۱۰ نویسه باشد'))
      clearRestoreInputs()
      return
    }
    if (file.size > 32 * 1024 * 1024) {
      void message.error(L('Backup file is too large (max 32 MiB)', 'فایل بکاپ بیش از حد بزرگ است (حداکثر ۳۲ مگابایت)'))
      clearRestoreInputs()
      return
    }
    const passphrase = restorePass
    modal.confirm({
      title: L('Restore this backup?', 'این بکاپ بازیابی شود؟'),
      content: L(
        `“${file.name}” will overwrite the current panel data (users, resellers, settings). This cannot be undone.`,
        `فایل «${file.name}» روی داده‌های فعلی پنل (کاربران، نماینده‌ها، تنظیمات) نوشته می‌شود و برگشت‌پذیر نیست.`,
      ),
      okText: L('Yes, restore and overwrite', 'بله، بازیابی و جایگزین کن'),
      okButtonProps: { danger: true },
      cancelText: L('Cancel', 'انصراف'),
      onOk: () => {
        askReauth(
          L('Restore this backup?', 'این بکاپ بازیابی شود؟'),
          async (r) => { await restore.mutateAsync({ file, passphrase, reauth: r }) },
          true,
        )
      },
      onCancel: clearRestoreInputs,
    })
  }

  // "Send backup now" sends the SAVED config: it must not run
  // before the bot is configured (token + passphrase + recipient)
  // or while token/recipient/interval/passphrase edits are still
  // unsaved — the backup would go out with the old settings
  // behind a success toast.
  const bb = backupBot.data
  const bbUnsaved = bbToken !== '' || bbPass !== '' ||
    (bb ? bbRecipient !== (bb.recipient_override ?? '') || bbInterval !== (bb.interval_hours ?? 24) : false)
  const bbNotReady = !bb
    ? L('Backup bot settings are still loading.', 'تنظیمات ربات بکاپ هنوز بارگذاری نشده است.')
    : !bb.has_token
      ? L('No backup bot token saved yet.', 'هنوز توکن ربات بکاپ ذخیره نشده است.')
      : !bb.has_passphrase
        ? L('No backup passphrase saved yet.', 'هنوز رمز بکاپ ذخیره نشده است.')
        : !bb.recipient_override && !bb.manager_connected
          ? L('No recipient: connect the Telegram manager or save a recipient override.', 'گیرنده‌ای نیست؛ مدیر تلگرام را وصل کنید یا گیرندهٔ جایگزین ذخیره کنید.')
          : bbUnsaved
            ? L('Unsaved changes above — save the backup bot first; sending now would use the old saved settings.', 'تغییر ذخیره‌نشده دارید؛ اول ربات بکاپ را ذخیره کنید، وگرنه ارسال با تنظیمات قدیمی انجام می‌شود.')
            : ''
  const field = (label: string, node: React.ReactNode) => (
    <div>
      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{label}</Typography.Text>
      <div style={{ marginTop: 6 }}>{node}</div>
    </div>
  )

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Encrypted backup', 'بکاپ رمزگذاری‌شده')} loading={backupBot.isLoading}>
        <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {field(
            L('Backup passphrase (min 10 chars)', 'رمز بکاپ (حداقل ۱۰ نویسه)'),
            <Space.Compact style={{ width: '100%' }}>
              <Input.Password value={backupPass} disabled={exportBusy} onChange={(e) => setBackupPass(e.target.value)} />
              <Button loading={exportBusy} disabled={exportBusy || backupPass.length < 10} onClick={() => askReauth(L('Download backup', 'دانلود بکاپ'), exportBackup)}>{L('Download backup', 'دانلود بکاپ')}</Button>
            </Space.Compact>,
          )}
          {field(
            L('Restore passphrase', 'رمز بازیابی'),
            <Input.Password value={restorePass} disabled={restore.isPending} onChange={(e) => setRestorePass(e.target.value)} />,
          )}
          {field(
            L('Restore from file', 'بازیابی از فایل'),
            <input
              ref={restoreFileInput}
              type="file"
              accept=".enc,.json"
              disabled={restore.isPending}
              style={{ maxWidth: '100%' }}
              onChange={(e) => {
                const f = e.target.files?.[0]
                // Clear now so cancelling still lets the same file be
                // picked again; the stashed File object is what restores.
                e.target.value = ''
                if (f) confirmRestore(f)
              }}
            />,
          )}
        </div>
      </Card>

      <Card
        title={L('Pre-restore snapshots', 'اسنپ‌شات‌های قبل از بازیابی')}
        loading={snapshots.isLoading}
        extra={
          <Button
            size="small"
            style={{ minHeight: 44 }}
            loading={snapshots.isFetching}
            disabled={snapshots.isFetching}
            aria-label={L('Refresh snapshot list', 'تازه‌کردن فهرست اسنپ‌شات‌ها')}
            onClick={() => void snapshots.refetch()}
          >
            {L('Refresh', 'تازه‌کردن')}
          </Button>
        }
      >
        <div style={{ maxWidth: 640, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {L(
              'Every restore first stores a snapshot of the state it overwrites. Snapshots stay here until you confirm (delete) them, so a bad restore can be rolled back.',
              'هر بازیابی اول از وضعیتی که روی آن نوشته می‌شود اسنپ‌شات می‌گیرد. اسنپ‌شات‌ها تا وقتی تأییدشان (حذفشان) نکنید اینجا می‌مانند تا بازیابی بد برگشت‌پذیر باشد.',
            )}
          </Typography.Text>
          {snapshots.error && !snapshots.data && (
            <LoadError error={snapshots.error} onRetry={() => void snapshots.refetch()} />
          )}
          {field(
            L('Snapshot passphrase (the passphrase of the restore that created it)', 'رمز اسنپ‌شات (همان رمز بازیابی‌ای که آن را ساخته)'),
            <Input.Password
              value={snapshotPass}
              disabled={!!snapshotBusy}
              autoComplete="off"
              aria-label={L('Snapshot passphrase', 'رمز اسنپ‌شات')}
              onChange={(e) => setSnapshotPass(e.target.value)}
            />,
          )}
          <div aria-live="polite" aria-busy={snapshots.isFetching || !!snapshotBusy}>
            {(snapshots.data?.snapshots ?? []).length === 0 && !snapshots.error ? (
              <Typography.Text type="secondary">
                {L('No pre-restore snapshots yet.', 'هنوز اسنپ‌شات قبل از بازیابی‌ای نیست.')}
              </Typography.Text>
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 12 }}>
                {(snapshots.data?.snapshots ?? []).map((s) => (
                  <li
                    key={s.id}
                    style={{
                      border: '1px solid var(--ant-color-border, rgba(128,128,128,0.35))',
                      borderRadius: 8,
                      padding: 12,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                      minWidth: 0,
                    }}
                  >
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2px 10px', alignItems: 'baseline', minWidth: 0 }}>
                      <time dateTime={new Date(s.created_at * 1000).toISOString()} style={{ fontWeight: 600 }}>
                        {fmtUnixDateTime(fa, s.created_at)}
                      </time>
                      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                        {fmtNum(fa, s.size_bytes)} {L('bytes', 'بایت')}
                      </Typography.Text>
                    </div>
                    <code dir="ltr" style={{ fontSize: 12, overflowWrap: 'anywhere', textAlign: 'left' }}>{s.id}</code>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                      <Button
                        style={{ flex: '1 1 120px', minHeight: 44 }}
                        loading={snapshotBusy === `${s.id}:download`}
                        disabled={!!snapshotBusy}
                        aria-label={L(`Download snapshot ${snapshotLabel(s)}`, `دانلود اسنپ‌شات ${snapshotLabel(s)}`)}
                        onClick={() => downloadSnapshot(s)}
                      >
                        {L('Download', 'دانلود')}
                      </Button>
                      <Button
                        danger
                        style={{ flex: '1 1 120px', minHeight: 44 }}
                        loading={snapshotBusy === `${s.id}:restore`}
                        disabled={!!snapshotBusy}
                        aria-label={L(`Restore snapshot ${snapshotLabel(s)}`, `بازیابی اسنپ‌شات ${snapshotLabel(s)}`)}
                        onClick={() => restoreSnapshot(s)}
                      >
                        {L('Restore', 'بازیابی')}
                      </Button>
                      <Button
                        style={{ flex: '1 1 120px', minHeight: 44 }}
                        loading={snapshotBusy === `${s.id}:confirm`}
                        disabled={!!snapshotBusy}
                        aria-label={L(`Confirm and delete snapshot ${snapshotLabel(s)}`, `تأیید و حذف اسنپ‌شات ${snapshotLabel(s)}`)}
                        onClick={() => confirmSnapshot(s)}
                      >
                        {L('Confirm / delete', 'تأیید / حذف')}
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </Card>

      <Card title={L('Backup bot (Telegram)', 'ربات بکاپ (تلگرام)')} loading={backupBot.isLoading}>
        {backupBot.error && !backupBot.data && (
          <LoadError error={backupBot.error} onRetry={() => void backupBot.refetch()} />
        )}
        <fieldset disabled={!backupBot.data} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
        <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <Switch
              checked={backupBot.data?.enabled}
              disabled={backupAct.isPending}
              loading={backupAct.isPending}
              onChange={(enabled) => {
                // Toggle only: unsaved recipient/interval edits are
                // saved by the Save button, never smuggled by a switch.
                if (!backupAct.isPending)
                  askReauth(
                    enabled ? L('Enable backup bot', 'فعال‌کردن ربات بکاپ') : L('Disable backup bot', 'غیرفعال‌کردن ربات بکاپ'),
                    async (r) => { await backupAct.mutateAsync(() => post('/api/settings/backup-bot', { enabled, ...r })) },
                  )
              }}
            />
            <Typography.Text>{L('Enabled', 'فعال')}</Typography.Text>
            <Typography.Text type="secondary" style={{ fontSize: 12.5, overflowWrap: 'anywhere' }}>
              {backupBot.data?.has_token ? backupBot.data.token_masked : L('No token saved', 'توکنی ثبت نشده')} ·{' '}
              {backupBot.data?.recipient_override
                ? L('custom backup recipient', 'گیرندهٔ جایگزین بکاپ')
                : backupBot.data?.manager_connected
                  ? L('goes to the Telegram manager', 'به مدیر تلگرام می‌رود')
                  : L('manager not connected', 'مدیر تلگرام وصل نیست')}{' '}
              · {L('every', 'هر')}{' '}
              {backupBot.data?.interval_hours ?? 24}h
              {backupBot.data?.last_error ? ` · ${friendlyApiError(backupBot.data.last_error)}` : ''}
            </Typography.Text>
          </div>
          {field(
            L('Bot token', 'توکن ربات'),
            <Input.Password
              placeholder={backupBot.data?.has_token ? backupBot.data.token_masked : L('Backup bot token', 'توکن ربات بکاپ')}
              value={bbToken}
              dir="ltr"
              onChange={(e) => setBbToken(e.target.value)}
            />,
          )}
          <div style={{ maxWidth: 220 }}>
            {field(
              L('Interval', 'بازه ارسال'),
              <InputNumber {...localeNumberParserProps} value={bbInterval} min={1} max={720} addonAfter={L('hours', 'ساعت')} style={{ width: '100%' }} onChange={(v) => setBbInterval(v ?? 24)} />,
            )}
          </div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {L(
              'Backups go to the connected Telegram manager by default.',
              'بکاپ پیش‌فرض به مدیر تلگرام وصل‌شده می‌رود.',
            )}
          </Typography.Text>
          <Collapse
            ghost
            items={[
              {
                key: 'advanced',
                label: L('Advanced (optional backup recipient override)', 'پیشرفته (گیرندهٔ جایگزین اختیاری بکاپ)'),
                forceRender: true,
                children: field(
                  L('Backup recipient override (empty = manager)', 'گیرندهٔ جایگزین بکاپ (خالی = مدیر تلگرام)'),
                  <Input value={bbRecipient} dir="ltr" style={{ textAlign: 'left' }} onChange={(e) => setBbRecipient(e.target.value)} />,
                ),
              },
            ]}
          />
          {field(
            L('Backup passphrase', 'رمز بکاپ'),
            <Input.Password
              placeholder={backupBot.data?.has_passphrase ? L('Passphrase saved (blank keeps it)', 'رمز ثبت شده (خالی = حفظ)') : L('Backup passphrase', 'رمز بکاپ')}
              value={bbPass}
              onChange={(e) => setBbPass(e.target.value)}
            />,
          )}
          <Space wrap>
            <Button
              type="primary"
              loading={backupAct.isPending}
              disabled={backupAct.isPending || (bbPass.length > 0 && bbPass.length < 10)}
              onClick={() => {
                const payload = {
                  enabled: backupBot.data?.enabled ?? false,
                  token: bbToken,
                  recipient: bbRecipient,
                  interval_hours: bbInterval,
                  passphrase: bbPass,
                }
                askReauth(L('Save backup bot', 'ذخیره ربات بکاپ'), async (r) => {
                  await backupAct.mutateAsync(async () => {
                    const out = await post('/api/settings/backup-bot', { ...payload, ...r })
                    setBbToken('')
                    setBbPass('')
                    return out
                  })
                })
              }}
            >
              {L('Save backup bot', 'ذخیره ربات بکاپ')}
            </Button>
            <Button loading={sendNow.isPending} disabled={sendNow.isPending || !!bbNotReady} onClick={() => { if (!sendNow.isPending && !bbNotReady) askReauth(L('Send backup now', 'ارسال بکاپ الان'), async (r) => { await sendNow.mutateAsync(r) }) }}>
              {L('Send backup now', 'ارسال بکاپ الان')}
            </Button>
          </Space>
          {bbNotReady && (
            <Typography.Text type="warning" style={{ fontSize: 12.5 }}>
              {bbNotReady}
            </Typography.Text>
          )}
        </div>
        </fieldset>
      </Card>
      <ReauthModal
        open={!!reauthFor}
        danger={reauthFor?.danger}
        title={reauthFor?.title ?? ''}
        body={L(
          'Backup actions need your current password (and the two-factor code when it is on).',
          'برای کارهای بکاپ، رمز فعلی‌تان لازم است (و کد دومرحله‌ای اگر فعال باشد).',
        )}
        okText={L('Confirm', 'تأیید')}
        onCancel={() => setReauthFor(null)}
        onSubmit={async (r) => {
          if (!reauthFor) return
          await reauthFor.run(r)
          setReauthFor(null)
        }}
      />
    </Space>
  )
}

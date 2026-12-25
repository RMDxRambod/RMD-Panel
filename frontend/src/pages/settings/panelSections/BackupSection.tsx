import { App, Button, Card, Collapse, Input, InputNumber, Space, Switch, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, downloadBlob, friendlyApiError, getToken, post, request, throwIf401 } from '../../../api/client'
import { useSeedOnStoredChange } from '../../../lib/panel'
import ReauthModal, { type Reauth } from '../../../components/ReauthModal'
import { LoadError } from '../../../components/ui'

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

  const exportBackup = async (r: Reauth) => {
    if (exportBusy) return
    setExportBusy(true)
    try {
      const res = await fetch(api('/api/settings/backup/export'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ passphrase: backupPass, ...r }),
      })
      if (!res.ok) {
        const body = await res.json().catch(() => null)
        const raw = typeof body?.error === 'string' ? body.error : ''
        // Wrong reauth password is a 401 too, but the session is
        // alive — only a plain 401 announces an expired session.
        if (res.status === 401 && !/reauth/i.test(raw)) throwIf401(res)
        throw new Error(friendlyApiError(raw, res.status))
      }
      // A 200 with a JSON/HTML body is an error page, not a backup:
      // never save it as .enc and call it a download.
      const type = res.headers.get('content-type') ?? ''
      if (type.includes('application/json') || type.includes('text/html')) {
        const body = await res.json().catch(() => null)
        throw new Error(friendlyApiError(body?.error ?? '', res.status))
      }
      const blob = await res.blob()
      if (blob.size === 0) throw new Error(L('Backup download failed', 'دانلود بکاپ انجام نشد'))
      downloadBlob(blob, 'rmd-panel-backup.enc')
      setBackupPass('')
    } finally {
      setExportBusy(false)
    }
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
              <InputNumber value={bbInterval} min={1} max={720} addonAfter={L('hours', 'ساعت')} style={{ width: '100%' }} onChange={(v) => setBbInterval(v ?? 24)} />,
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
            <Button loading={sendNow.isPending} disabled={sendNow.isPending} onClick={() => { if (!sendNow.isPending) askReauth(L('Send backup now', 'ارسال بکاپ الان'), async (r) => { await sendNow.mutateAsync(r) }) }}>
              {L('Send backup now', 'ارسال بکاپ الان')}
            </Button>
          </Space>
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

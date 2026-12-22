import { App, Button, Card, Collapse, Input, InputNumber, Space, Switch, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, getToken, post, request } from '../../../api/client'
import { errText } from '../../../lib/panel'

// Encrypted backup + Telegram backup bot (Settings > Backup).
export default function BackupSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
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
  useEffect(() => {
    if (backupBot.data) {
      setBbRecipient(backupBot.data.recipient_override ?? '')
      setBbInterval(backupBot.data.interval_hours ?? 24)
    }
  }, [backupBot.data])
  const backupAct = useMutation({
    mutationFn: async (fn: () => Promise<unknown>) => fn(),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['backup-bot'] })
      void message.success(L('Done', 'انجام شد'))
    },
    onError: (e) => void message.error(errText(e, 'Failed')),
  })

  const exportBackup = async () => {
    const res = await fetch(api('/api/settings/backup/export'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
      body: JSON.stringify({ passphrase: backupPass }),
    })
    if (!res.ok) {
      void message.error((await res.json().catch(() => ({})))?.error ?? 'Failed')
      return
    }
    const blob = await res.blob()
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'rmd-panel-backup.enc'
    a.click()
    URL.revokeObjectURL(a.href)
  }
  const restoreBackup = async (file: File) => {
    const archive = JSON.parse(await file.text())
    const res = await post<{ note: string }>('/api/settings/backup/restore', {
      passphrase: restorePass,
      archive,
    })
    void message.success(res.note)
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
              <Input.Password value={backupPass} onChange={(e) => setBackupPass(e.target.value)} />
              <Button onClick={() => void exportBackup()}>{L('Download backup', 'دانلود بکاپ')}</Button>
            </Space.Compact>,
          )}
          {field(
            L('Restore passphrase', 'رمز بازیابی'),
            <Input.Password value={restorePass} onChange={(e) => setRestorePass(e.target.value)} />,
          )}
          {field(
            L('Restore from file', 'بازیابی از فایل'),
            <input
              type="file"
              accept=".enc,.json"
              style={{ maxWidth: '100%' }}
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) void restoreBackup(f).catch((err) => message.error(errText(err, 'Failed')))
              }}
            />,
          )}
        </div>
      </Card>

      <Card title={L('Backup bot (Telegram)', 'ربات بکاپ (تلگرام)')} loading={backupBot.isLoading}>
        <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <Switch
              checked={backupBot.data?.enabled}
              onChange={(enabled) =>
                backupAct.mutate(() =>
                  post('/api/settings/backup-bot', {
                    enabled,
                    recipient: backupBot.data?.recipient_override ?? '',
                    interval_hours: backupBot.data?.interval_hours ?? 24,
                  }),
                )
              }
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
              {backupBot.data?.last_error ? ` · ${backupBot.data.last_error}` : ''}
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
              onClick={() =>
                backupAct.mutate(() =>
                  post('/api/settings/backup-bot', {
                    enabled: backupBot.data?.enabled ?? false,
                    token: bbToken,
                    recipient: bbRecipient,
                    interval_hours: bbInterval,
                    passphrase: bbPass,
                  }),
                )
              }
            >
              {L('Save backup bot', 'ذخیره ربات بکاپ')}
            </Button>
            <Button onClick={() => backupAct.mutate(() => post('/api/settings/backup-bot/send', {}))}>
              {L('Send backup now', 'ارسال بکاپ الان')}
            </Button>
          </Space>
        </div>
      </Card>
    </Space>
  )
}

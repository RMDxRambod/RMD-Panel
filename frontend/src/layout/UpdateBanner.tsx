import { App, Alert, Button, Input, Modal, Space } from 'antd'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request, ApiError, api, friendlyApiError } from '../api/client'
import type { UpdateStatus } from '../api/types'
import { useRole } from '../lib/panel'

const DISMISS = 'wpdns_update_dismissed'
const RESULT = 'wpdns_update_result'

const normVersion = (v?: string) => (v ?? '').trim().replace(/^v/, '')
export const versionCmp = (a: string, b: string): number | null => {
  const pa = normVersion(a).split('.').map(Number)
  const pb = normVersion(b).split('.').map(Number)
  if (pa.length !== 3 || pb.length !== 3 || [...pa, ...pb].some((n) => !Number.isInteger(n) || n < 0)) return null
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1
  return 0
}

// Waits for the daemon to go away and come back, then reloads to the login page:
// an update restarts the service, and sessions live in memory.
// Round 29: every probe has its own timeout (a hung fetch used to
// stall the whole wait forever), the probe reads the public
// identity endpoint (the old session token is dead after the
// restart, so /api/update/status could not report the version),
// and when the panel returns its CURRENT version is compared
// with the target: coming back on the old version is a rollback
// and is reported as one, never as a successful update. The
// verdict rides sessionStorage across the reload to login.
export function waitForRestart(
  onTimeout: () => void,
  opts?: { targetVersion?: string; previousVersion?: string },
) {
  const started = Date.now()
  let sawDown = false
  let downStreak = 0
  const finish = (kind: 'updated' | 'rollback' | 'unknown', current: string) => {
    if (kind === 'unknown') {
      location.reload()
      return
    }
    try {
      sessionStorage.setItem(RESULT, JSON.stringify({
        kind, current, target: normVersion(opts?.targetVersion), previous: normVersion(opts?.previousVersion),
      }))
    } catch { /* storage blocked: reload still happens */ }
    location.reload()
  }
  const tick = async () => {
    let current = ''
    try {
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), 5000)
      try {
        const res = await fetch(api('/api/v2/version'), { signal: ctrl.signal })
        if (!res.ok) throw new Error(`probe ${res.status}`)
        if (res.ok) {
          const body = await res.json().catch(() => null) as { version?: { version?: string } | string } | null
          current = normVersion(typeof body?.version === 'string' ? body.version : body?.version?.version)
        }
      } finally {
        clearTimeout(timer)
      }
    } catch {
      // One timed-out probe is a slow panel, not a restart:
      // only a sustained outage counts as "went down", so a
      // slow old version can never read as a rollback.
      downStreak += 1
      if (downStreak >= 2) sawDown = true
    }
    if (current) downStreak = 0
    const target = normVersion(opts?.targetVersion)
    if (current && target && versionCmp(current, target) === 0) {
      finish('updated', current)
      return
    }
    if (current && sawDown) {
      // Back up, but not on the target version: the update was
      // rolled back (or never applied). Say exactly that.
      finish(target ? 'rollback' : 'unknown', current)
      return
    }
    // Never went down: the updater failed before it touched the service.
    if ((!sawDown && Date.now() - started > 120_000) || Date.now() - started > 600_000) {
      onTimeout()
      return
    }
    setTimeout(tick, 3000)
  }
  setTimeout(tick, 3000)
}

export default function UpdateBanner() {
  const { t, i18n } = useTranslation()
  const { isAdmin, me } = useRole()
  const { message } = App.useApp()
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [hidden, setHidden] = useState(() => {
    try {
      return sessionStorage.getItem(DISMISS)
    } catch {
      return null
    }
  })

  // The server re-checks GitHub every 6 hours; this only re-reads its answer.
  // Updating is admin-only: operator/viewer sessions neither see the
  // banner nor poll the endpoint.
  const status = useQuery({
    queryKey: ['update-status'],
    queryFn: () => request<UpdateStatus>('/api/update/status'),
    refetchInterval: 10 * 60_000,
    retry: false,
    enabled: isAdmin,
  })
  // Round 80: the code prompt follows the CALLER's own 2FA
  // (me.totp_enabled), not the primary's config flag -- an
  // extra admin with their own TOTP was never asked, and one
  // without was asked for a code they do not have.
  const totpEnabled = !!me?.totp_enabled

  // Round 29: surface the post-restart verdict waitForRestart
  // stored before reloading to login (success vs rollback).
  useEffect(() => {
    let raw: string | null = null
    try {
      raw = sessionStorage.getItem(RESULT)
      if (raw) sessionStorage.removeItem(RESULT)
    } catch { /* storage blocked */ }
    if (!raw) return
    try {
      const r = JSON.parse(raw) as { kind?: string; current?: string; target?: string; previous?: string }
      const fa = i18n.language.startsWith('fa')
      if (r.kind === 'updated') {
        void message.success(fa ? `آپدیت انجام شد؛ پنل حالا روی نسخهٔ ${r.current} است.` : `Update applied; the panel is now on ${r.current}.`)
      } else if (r.kind === 'rollback') {
        void message.warning(fa
          ? `آپدیت به ${r.target} اعمال نشد و پنل با نسخهٔ ${r.current} برگشت (rollback)؛ نسخهٔ فعلی همان ${r.current} است. لاگ آپدیت را بررسی کنید.`
          : `The update to ${r.target} was not applied; the panel came back on ${r.current} (rollback). Check the update log.`)
      }
    } catch { /* malformed verdict: stay silent */ }
    // Once on mount; language at that moment is the user's.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const apply = useMutation({
    mutationFn: (version: string) => post('/api/update/apply', { version, current_password: password, code }),
    onSuccess: (_data, version) => {
      setPassword('')
      setCode('')
      setOpen(false)
      setBusy(true)
      waitForRestart(() => {
        setBusy(false)
        void message.error(t('settings.update.slow'))
      }, { targetVersion: version, previousVersion: status.data?.current })
    },
    onError: (e) => void message.error(e instanceof ApiError ? e.message : t('update.failed')),
  })

  const st = status.data
  if (!isAdmin || !st?.available || hidden === st.latest) return null

  return (
    <>
      <Alert
        banner
        type="success"
        showIcon
        title={
          <Space wrap>
            <strong>{busy ? t('update.updating') : t('update.available')}</strong>
            <code dir="ltr">{`${st.current} → ${st.latest}`}</code>
            {st.url && (
              <a href={st.url} target="_blank" rel="noopener noreferrer">
                {t('update.whatsNew')}
              </a>
            )}
          </Space>
        }
        action={
          <Space>
            <Button
              type="primary"
              size="small"
              disabled={busy || st.in_progress}
              title={st.can_apply ? undefined : friendlyApiError(st.blocked_reason ?? '')}
              onClick={() => {
                if (st.can_apply) {
                  setPassword('')
                  setCode('')
                  setOpen(true)
                } else void message.error(st.blocked_reason ? friendlyApiError(st.blocked_reason) : t('update.failed'))
              }}
            >
              {t('update.now')}
            </Button>
            <Button
              size="small"
              disabled={busy}
              onClick={() => {
                try {
                  sessionStorage.setItem(DISMISS, st.latest)
                } catch {
                  /* storage blocked */
                }
                setHidden(st.latest)
              }}
            >
              {t('update.later')}
            </Button>
          </Space>
        }
      />
      <Modal
        open={open}
        title={t('update.confirmTitle')}
        okText={t('update.now')}
        cancelText={t('common.cancel')}
        confirmLoading={apply.isPending}
        closable={!apply.isPending}
        maskClosable={!apply.isPending}
        keyboard={!apply.isPending}
        cancelButtonProps={{ disabled: apply.isPending }}
        okButtonProps={{ disabled: !password || apply.isPending || (totpEnabled && code.trim().length < 6) }}
        onCancel={() => {
          if (apply.isPending) return
          setPassword('')
          setCode('')
          setOpen(false)
        }}
        onOk={() => apply.mutate(st.latest)}
      >
        <p>{t('update.confirmBody')}</p>
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Input.Password autoFocus placeholder={t('update.password')} value={password} disabled={apply.isPending} onChange={(e) => setPassword(e.target.value)} onPressEnter={() => password && !apply.isPending && (!totpEnabled || code.trim().length >= 6) && apply.mutate(st.latest)} />
          {totpEnabled && <Input placeholder={t('update.code')} inputMode="numeric" autoComplete="one-time-code" dir="ltr" maxLength={6} value={code} disabled={apply.isPending} onChange={(e) => setCode(e.target.value)} onPressEnter={() => password && code.trim().length >= 6 && !apply.isPending && apply.mutate(st.latest)} />}
        </Space>
      </Modal>
    </>
  )
}

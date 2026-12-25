import { Alert, App, Button, Card, Descriptions, Form, Input, Progress, Space, Tag, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../../api/client'
import type { AcmeStatus, IpCertStatus } from '../../api/types'
import { errText, useConfig } from '../../lib/panel'
import { fmtDateTime, fmtNum } from '../../lib/locale'
import { LoadError } from '../../components/ui'

type Purpose = 'panel' | 'dot' | 'subscription'

// RFC3339 from the API, or empty / Go zero time when unset.
function parseDate(value: string): Date | null {
  if (!value || value.startsWith('0001-')) return null
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? null : d
}

// Status of the short-lived Let's Encrypt certificate issued for the
// server IP itself (1.0.39). Rendered only in IP mode: the backend
// reports ip_cert.enabled=false in domain mode, and older backends omit
// ip_cert entirely — both show nothing. Polling follows this page's
// pattern: fast (700 ms, like an issuance run) while issuing, then a
// slow refresh so expiry/retry times stay current.
function IpCertCard() {
  const { t, i18n } = useTranslation()
  const status = useQuery({
    queryKey: ['acme-status', 'ip-cert'],
    queryFn: () => request<AcmeStatus>('/api/tls/acme/status'),
    // Polling stops on error instead of hammering a failing endpoint.
    refetchInterval: (query) =>
      query.state.error ? false : query.state.data?.ip_cert?.state === 'pending' ? 700 : 15_000,
    retry: false,
  })

  const cert = status.data?.ip_cert
  if (status.error && !status.data)
    return (
      <Card title={t('settings.certs.ipTitle')}>
        <LoadError error={status.error} onRetry={() => void status.refetch()} />
      </Card>
    )
  if (!cert?.enabled) return null

  const fmt = (value: string) => (parseDate(value) ? fmtDateTime(i18n.language === 'fa', parseDate(value)!) : null) ?? null
  const expiry = parseDate(cert.not_after)
  // Days left as of the last poll, so render stays pure and the count
  // refreshes with the status instead of the wall clock.
  const daysLeft = expiry ? Math.ceil((expiry.getTime() - status.dataUpdatedAt) / 86_400_000) : null
  const stateMeta: Record<IpCertStatus['state'], { color?: string; label: string }> = {
    valid: { color: 'green', label: t('settings.certs.ipStateValid') },
    pending: { color: 'blue', label: t('settings.certs.ipStatePending') },
    failed: { color: 'red', label: t('settings.certs.ipStateFailed') },
    disabled: { label: t('settings.certs.ipStateDisabled') },
  }
  const meta = stateMeta[cert.state] ?? stateMeta.disabled

  return (
    <Card title={t('settings.certs.ipTitle')} extra={<Tag color={meta.color} style={{ marginInlineEnd: 0 }}>{meta.label}</Tag>}>
      <Space orientation="vertical" style={{ width: '100%' }}>
        <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>{t('settings.certs.ipHelp')}</Typography.Paragraph>
        {cert.state === 'failed' && (
          <Alert
            type="error"
            showIcon
            title={t('settings.certs.ipFailedTitle')}
            description={
              <>
                {cert.last_error_fa && <div>{cert.last_error_fa}</div>}
                <div>{t('settings.certs.ipFailedHelp')}</div>
              </>
            }
          />
        )}
        {cert.state !== 'failed' && cert.last_error_fa && (
          <Alert type="warning" showIcon title={t('settings.certs.ipErrorTitle')} description={cert.last_error_fa} />
        )}
        <Descriptions column={1} size="small" bordered>
          <Descriptions.Item label={t('settings.certs.ipStatus')}>
            <Tag color={meta.color} style={{ marginInlineEnd: 0 }}>{meta.label}</Tag>
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.certs.ipAddress')}>
            {cert.ip ? <span dir="ltr">{cert.ip}</span> : '—'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.certs.ipHttps')}>
            <Tag color={cert.https ? 'green' : 'orange'} style={{ marginInlineEnd: 0 }}>
              {cert.https ? t('settings.certs.ipHttpsOn') : t('settings.certs.ipHttpsOff')}
            </Tag>
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.certs.ipExpiry')}>
            {expiry && daysLeft !== null
              ? `${fmtDateTime(i18n.language === 'fa', expiry)} · ${daysLeft > 0 ? t('settings.certs.ipDaysLeft', { days: fmtNum(i18n.language === 'fa', daysLeft) }) : t('settings.certs.ipExpired')}`
              : t('settings.certs.ipNoExpiry')}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.certs.ipLastAttempt')}>
            {fmt(cert.last_attempt_at) ?? t('settings.certs.ipNever')}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.certs.ipNextRetry')}>
            {fmt(cert.next_retry_at) ?? '—'}
          </Descriptions.Item>
        </Descriptions>
        {cert.telegram_note_fa && (
          <Alert type="info" showIcon title={t('settings.certs.ipTelegramNote')} description={cert.telegram_note_fa} />
        )}
      </Space>
    </Card>
  )
}

// One Let's Encrypt issuance card. The daemon single-flights ACME runs, so all
// three cards share one status endpoint and only the one that started it polls.
function CertCard({ purpose, title, help, initialDomain, initialEmail, showEmail }: { purpose: Purpose; title: string; help: string; initialDomain: string; initialEmail: string; showEmail: boolean }) {
  const { t } = useTranslation()
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [domain, setDomain] = useState(initialDomain)
  const [email, setEmail] = useState(initialEmail)
  const dirty = useRef({ domain: false, email: false })
  const [polling, setPolling] = useState(false)
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string } | null>(null)

  // Reseed only untouched fields: issuing on one card invalidates
  // config, and that refetch must not wipe a domain typed on another.
  useEffect(() => { if (!dirty.current.domain) setDomain(initialDomain) }, [initialDomain])
  useEffect(() => { if (!dirty.current.email) setEmail(initialEmail) }, [initialEmail])

  const status = useQuery({
    queryKey: ['acme-status', purpose],
    queryFn: () => request<AcmeStatus>('/api/tls/acme/status'),
    enabled: polling,
    refetchInterval: (query) => (query.state.error ? false : 700),
    retry: false,
  })

  const s = status.data
  useEffect(() => {
    if (polling && status.error) {
      setPolling(false)
      setOutcome({ ok: false, text: errText(status.error, t('shared.failed')) })
    }
  }, [polling, status.error, t])
  useEffect(() => {
    if (!polling || !s || s.running) return
    setPolling(false)
    if (s.error) setOutcome({ ok: false, text: s.error })
    else setOutcome({ ok: true, text: s.last_detail || t('settings.certs.issued') })
    void qc.invalidateQueries({ queryKey: ['config'] })
  }, [polling, s, qc, t])

  const issue = useMutation({
    mutationFn: () => post<{ issuing: boolean; detail: string }>('/api/tls/issue', { domain: domain.trim(), email: email.trim(), purpose }),
    onSuccess: (r) => {
      if (r.issuing) {
        setOutcome(null)
        setPolling(true)
      } else {
        setOutcome({ ok: true, text: r.detail })
        void qc.invalidateQueries({ queryKey: ['config'] })
      }
    },
    onError: (e) => void message.error(errText(e, t('shared.failed'))),
  })

  const running = polling && (s?.running ?? true)
  // Panel and subscription need a name; DoT/DoH and subscription may be cleared to fall back to the panel's.
  const canClear = purpose !== 'panel'
  const disabled = running || issue.isPending || (!canClear && !domain.trim())

  return (
    <Card title={title}>
      <Form layout="vertical">
        <Typography.Paragraph type="secondary">{help}</Typography.Paragraph>
        <Form.Item label={t('settings.certs.domain')}>
          <Input dir="ltr" value={domain} disabled={running || issue.isPending} onChange={(e) => { dirty.current.domain = true; setDomain(e.target.value) }} placeholder="dot.example.com" />
        </Form.Item>
        {showEmail && (
          <Form.Item label={t('settings.certs.email')} help={t('settings.certs.emailHelp')}>
            <Input dir="ltr" type="email" value={email} disabled={running || issue.isPending} onChange={(e) => { dirty.current.email = true; setEmail(e.target.value) }} placeholder="admin@example.com" />
          </Form.Item>
        )}
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Button type="primary" loading={running || issue.isPending} disabled={disabled} onClick={() => issue.mutate()}>
            {domain.trim() || !canClear ? t('settings.certs.issue') : t('settings.certs.clear')}
          </Button>
          {running && <Progress percent={s?.progress ?? 0} status="active" format={(p) => `${p ?? 0}%`} />}
          {running && s?.detail && <Typography.Text type="secondary">{s.detail}</Typography.Text>}
          {outcome && <Alert type={outcome.ok ? 'success' : 'error'} showIcon title={outcome.text} closable onClose={() => setOutcome(null)} />}
        </Space>
      </Form>
    </Card>
  )
}

export default function CertificatesTab() {
  const { t } = useTranslation()
  const { data: cfg } = useConfig()
  if (!cfg) return <Card loading />
  return (
    <div className="card-columns">
      <IpCertCard />
      <CertCard purpose="dot" title={t('settings.certs.dotTitle')} help={t('settings.certs.dotHelp')} initialDomain={cfg.tls?.dot_domain ?? ''} initialEmail={cfg.tls?.email ?? ''} showEmail={false} />
      <CertCard purpose="subscription" title={t('settings.certs.subTitle')} help={t('settings.certs.subHelp')} initialDomain={cfg.subscription?.domain ?? ''} initialEmail={cfg.tls?.email ?? ''} showEmail={false} />
      <CertCard purpose="panel" title={t('settings.certs.panelTitle')} help={t('settings.certs.panelHelp')} initialDomain={cfg.tls?.domain ?? ''} initialEmail={cfg.tls?.email ?? ''} showEmail />
    </div>
  )
}

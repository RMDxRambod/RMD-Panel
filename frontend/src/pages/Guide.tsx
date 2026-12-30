import { Alert, Button, Card, Space, Tabs, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { ADMIN_BASE } from '../api/client'
import CopyButton from '../components/CopyButton'
import { errText, useConfig } from '../lib/panel'
import { certStatusLabel, fmtDateTime } from '../lib/locale'

type Value = 'ip' | 'ip2' | 'dot' | 'doh'
interface Platform {
  key: string
  steps: number
  values: Value[]
}

// Step text lives in i18n as guide.<key>.s1…sN so FA and EN stay in lockstep.
const PLATFORMS: Platform[] = [
  { key: 'ps', steps: 5, values: ['ip', 'ip2'] },
  { key: 'xbox', steps: 5, values: ['ip', 'ip2'] },
  { key: 'switch', steps: 5, values: ['ip', 'ip2'] },
  { key: 'android', steps: 7, values: ['dot', 'ip', 'ip2'] },
  { key: 'ios', steps: 5, values: ['ip', 'ip2', 'doh'] },
  { key: 'win', steps: 6, values: ['ip', 'ip2', 'doh'] },
  { key: 'router', steps: 4, values: ['ip', 'ip2'] },
]

function ValueRow({ label, value, missing }: { label: string; value: string; missing: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: '8px 12px', borderRadius: 8, background: 'rgba(128,128,128,0.12)' }}>
      <Typography.Text type="secondary" style={{ minWidth: 110 }}>
        {label}
      </Typography.Text>
      {value ? (
        <>
          <code dir="ltr" style={{ flex: 1, wordBreak: 'break-all' }}>
            {value}
          </code>
          <CopyButton text={value} name={label} />
        </>
      ) : (
        <Typography.Text type="warning">{missing}</Typography.Text>
      )}
    </div>
  )
}

export default function Guide() {
  const { t, i18n } = useTranslation()
  const { data: cfg, error, refetch } = useConfig()

  if (error && !cfg) return <Alert type="error" showIcon title={errText(error, t('shared.failed'))} action={<Button size="small" onClick={() => void refetch()}>{t('common.retry')}</Button>} />
  if (!cfg) return <Card loading />

  // Primary comes from dns_primary (the serving node's address
  // the backend resolved), never the raw public_ip setting,
  // which may be unset or a different address entirely.
  const ip = cfg.dns_primary ?? ''
  // The DoT/DoH name is the only one the 853 certificate is guaranteed to cover.
  // Only the ready contract hostname is advertised: valid
  // certificate + running DoT listener (backend private_dns.go).
  const dot = cfg.private_dns_ready ? (cfg.private_dns_hostname ?? '') : ''
  // Round 58: DoH gated exactly like DoT -- a stored doh_url
  // with 8443 refused was handed out as a working value.
  const doh = cfg.doh_ready ? (cfg.doh_url ?? '') : ''
  // Single-DNS delivery: the second field is always empty,
  // whatever a stored/reported second address says — never a
  // repeat of the Primary (routers reject the duplicate).
  const ip2 = ''
  const val: Record<Value, string> = { ip, ip2, dot, doh }
  const label: Record<Value, string> = { ip: t('guide.valIp'), ip2: t('guide.valIp2'), dot: t('guide.valDot'), doh: t('guide.valDoh') }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div>
        <Typography.Title level={1} style={{ margin: 0 }}>
          {t('guide.title')}
        </Typography.Title>
        <Typography.Text type="secondary">{t('guide.subtitle')}</Typography.Text>
      </div>

      <Card title={t('guide.yourValues')} size="small">
        <Space orientation="vertical" style={{ width: '100%' }}>
          {(['ip', 'ip2', 'dot', 'doh'] as const).map((v) => (
            <ValueRow key={v} label={label[v]} value={val[v]} missing={t(v === 'dot' ? 'guide.noDot' : v === 'ip2' ? 'guide.singleNote' : 'guide.noValue')} />
          ))}
          {ip && !ip2 && <Alert type="warning" showIcon title={t('guide.singleNote')} />}
          {!dot && <Alert type="info" showIcon title={t('guide.dotHint')} />}
          <Typography.Text type="secondary">
            {t('guide.certStatus')}: {certStatusLabel(i18n.language === 'fa', cfg.private_dns_cert_status)}
            {cfg.private_dns_cert_expires_at && !isNaN(Date.parse(cfg.private_dns_cert_expires_at))
              ? ` · ${i18n.language === 'fa' ? 'انقضا' : 'expires'}: ${fmtDateTime(i18n.language === 'fa', new Date(cfg.private_dns_cert_expires_at))}`
              : ''}
            {' · DoT: '}{cfg.dot_ready ? '✓' : '—'}{' · DoH: '}{cfg.doh_ready ? '✓' : '—'}
          </Typography.Text>
          <Typography.Text type="secondary">{t('guide.whitelist')}</Typography.Text>
        </Space>
      </Card>

      <Tabs
        type="card"
        items={PLATFORMS.map((p) => ({
          key: p.key,
          label: t(`guide.${p.key}.name`),
          children: (
            <Space orientation="vertical" style={{ width: '100%' }}>
              <ol style={{ margin: 0, paddingInlineStart: 22, display: 'grid', gap: 6 }}>
                {Array.from({ length: p.steps }, (_, i) => (
                  <li key={i}>{t(`guide.${p.key}.s${i + 1}`)}</li>
                ))}
              </ol>
              {p.values.map((v) => (
                <ValueRow key={v} label={label[v]} value={val[v]} missing={t(v === 'dot' ? 'guide.noDot' : v === 'ip2' ? 'guide.singleNote' : 'guide.noValue')} />
              ))}
              {t(`guide.${p.key}.note`, { defaultValue: '' }) && <Alert type="info" showIcon title={t(`guide.${p.key}.note`)} />}
            </Space>
          ),
        }))}
      />

      <Card title={t('guide.testTitle')} size="small">
        <Typography.Text>{t('guide.testBody')}</Typography.Text>
      </Card>

      <Typography.Text type="secondary">
        {t('guide.moreHelp')}{' '}
        <a href={`${ADMIN_BASE}/guide-${i18n.language === 'fa' ? 'fa' : 'en'}.html`} target="_blank" rel="noopener noreferrer">
          {i18n.language === 'fa' ? 'راهنمای فارسی کامل' : 'Full English guide'}
        </a>
      </Typography.Text>
    </Space>
  )
}


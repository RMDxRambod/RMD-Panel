import { Typography } from 'antd'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { ClientRow } from '../api/types'
import { statusOf } from '../pages/clients/helpers'

// One page header everywhere: 20px title, one muted subtitle line, and at
// most one primary action on the end side (Pasarguard density).
export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
      <div style={{ minWidth: 0 }}>
        <Typography.Title level={4} style={{ margin: 0, fontSize: 20, fontWeight: 700, lineHeight: 1.35 }}>
          {title}
        </Typography.Title>
        {subtitle && (
          <Typography.Text type="secondary" style={{ fontSize: 13 }}>
            {subtitle}
          </Typography.Text>
        )}
      </div>
      {action}
    </div>
  )
}

// Soft status pill with a dot — the only status chrome a user row carries.
export function StatusPill({ c }: { c: ClientRow }) {
  const { t } = useTranslation()
  const s = statusOf(c)
  return <span className={`rmd-status rmd-status-${s}`}>{t(`clients.${s}`)}</span>
}

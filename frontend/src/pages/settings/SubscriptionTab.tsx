import { App, Button, Card, Form, Input, InputNumber, Popconfirm, Space, Switch, Typography, Upload } from 'antd'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, getToken, post } from '../../api/client'
import type { SubscriptionConfig } from '../../api/types'
import { errText, useConfig, useSeedOnStoredChange } from '../../lib/panel'
import { LoadError } from '../../components/ui'

export default function SubscriptionTab() {
  const { t, i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const [logoVer, setLogoVer] = useState(0)
  const [logoErr, setLogoErr] = useState(false)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const { data: cfg, error, refetch } = useConfig()
  const sub = cfg?.subscription
  const [enabled, setEnabled] = useState(true)
  const [domain, setDomain] = useState('')
  const [port, setPort] = useState<number | null>(0)
  const [title, setTitle] = useState('')

  // Seed per stored field: a config refetch never wipes typing in a
  // field whose stored value did not change.
  useSeedOnStoredChange(
    sub ? { enabled: sub.enabled, domain: sub.domain, port: sub.port, title: sub.title } : {},
    (key, value) => {
      if (key === 'enabled') setEnabled(value)
      else if (key === 'domain') setDomain(value)
      else if (key === 'port') setPort(value)
      else if (key === 'title') setTitle(value)
    },
  )

  const save = useMutation({
    // Fields this form does not edit are sent back as read so a save never wipes them.
    mutationFn: (s: SubscriptionConfig) =>
      post<{ listener_error?: string }>('/api/settings/subscription', {
        ...s,
        enabled,
        domain: domain.trim(),
        port: port ?? 0,
        title: title.trim(),
        uri_path: s.uri_path || '/sub',
      }),
    onSuccess: (r) => {
      if (r.listener_error) void message.warning(`${t('settings.subscription.listenerError')}: ${r.listener_error}`)
      else void message.success(t('settings.subscription.saved'))
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: (e) => void message.error(errText(e, t('shared.failed'))),
  })

  return (
    <Card loading={!cfg && !error} title={t('settings.subscription.title')}>
      {error && !cfg && <LoadError error={error} onRetry={() => void refetch()} />}
      <Form layout="vertical" disabled={!sub}>
        <Typography.Paragraph type="secondary">{t('settings.subscription.help')}</Typography.Paragraph>
        <Form.Item label={t('settings.subscription.enabled')}>
          <Switch checked={enabled} onChange={setEnabled} />
        </Form.Item>
        <Form.Item label={t('settings.subscription.domain')} help={t('settings.subscription.domainHelp')}>
          <Input dir="ltr" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="sub.example.com" />
        </Form.Item>
        <Form.Item label={t('settings.subscription.port')} help={t('settings.subscription.portHelp')}>
          <InputNumber min={0} max={65535} value={port} onChange={setPort} style={{ width: 140 }} />
        </Form.Item>
        <Form.Item label={t('settings.subscription.portalTitle')}>
          <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={80} />
        </Form.Item>
        <Form.Item label={t('settings.subscription.origin')}>
          <code dir="ltr" style={{ wordBreak: 'break-all' }}>{cfg?.subscription_origin || t('settings.subscription.noOrigin')}</code>
        </Form.Item>

        <Form.Item label={fa ? 'لوگوی پورتال اشتراک' : 'Subscription portal logo'} help={fa ? 'PNG/JPG/WebP تا ۵۱۲ کیلوبایت' : 'PNG/JPG/WebP, up to 512 KiB'}>
          <Space wrap>
            {!logoErr && (
              <img
                src={`/sub-logo?v=${logoVer}`}
                alt=""
                width={48}
                height={48}
                style={{ objectFit: 'contain', borderRadius: 8 }}
                onError={() => setLogoErr(true)}
              />
            )}
            <Upload
              accept="image/png,image/jpeg,image/webp"
              showUploadList={false}
              customRequest={async ({ file, onSuccess, onError }) => {
                const fd = new FormData()
                fd.append('logo', file as File)
                try {
                  const res = await fetch(api('/api/settings/subscription/logo'), {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${getToken()}` },
                    body: fd,
                  })
                  if (!res.ok) {
                    const body = await res.json().catch(() => null)
                    throw new Error(body?.error ?? res.statusText)
                  }
                  setLogoErr(false)
                  setLogoVer((v) => v + 1)
                  void message.success(fa ? 'لوگو ذخیره شد' : 'Logo saved')
                  onSuccess?.({})
                } catch (e) {
                  void message.error(errText(e, fa ? 'آپلود نشد' : 'Upload failed'))
                  onError?.(e as Error)
                }
              }}
            >
              <Button>{fa ? 'آپلود لوگو' : 'Upload logo'}</Button>
            </Upload>
            <Popconfirm
              title={fa ? 'لوگو حذف شود؟' : 'Remove the logo?'}
              okText={fa ? 'حذف' : 'Remove'}
              okButtonProps={{ danger: true }}
              cancelText={t('common.cancel')}
              onConfirm={async () => {
                try {
                  const res = await fetch(api('/api/settings/subscription/logo'), {
                    method: 'DELETE',
                    headers: { Authorization: `Bearer ${getToken()}` },
                  })
                  if (!res.ok) throw new Error(res.statusText)
                  setLogoErr(true)
                  setLogoVer((v) => v + 1)
                  void message.success(fa ? 'لوگو حذف شد' : 'Logo removed')
                } catch (e) {
                  void message.error(errText(e, fa ? 'حذف نشد' : 'Delete failed'))
                }
              }}
            >
              <Button danger>{fa ? 'حذف لوگو' : 'Remove logo'}</Button>
            </Popconfirm>
          </Space>
        </Form.Item>
        <Button type="primary" loading={save.isPending} disabled={!sub} onClick={() => sub && save.mutate(sub)}>
          {t('shared.save')}
        </Button>
      </Form>
    </Card>
  )
}

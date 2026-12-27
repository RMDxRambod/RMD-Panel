import { App, Button, Card, Form, Input, InputNumber, Popconfirm, Space, Switch, Typography, Upload } from 'antd'
import { localeNumberParserProps } from '../../lib/locale'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, friendlyApiError, getToken, post, request, throwIf401 } from '../../api/client'
import type { PanelConfig, SubscriptionConfig } from '../../api/types'
import { errText, useConfig, useSeedOnStoredChange } from '../../lib/panel'
import { LoadError } from '../../components/ui'

export default function SubscriptionTab() {
  const { t, i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const [logoVer, setLogoVer] = useState(0)
  // unknown until /sub-logo answers: remove stays disabled
  // until a logo is proven present.
  const [logoErr, setLogoErr] = useState(true)
  const [logoBusy, setLogoBusy] = useState(false)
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
    (key) => (key === 'enabled' ? enabled : key === 'domain' ? domain : key === 'port' ? port : title),
  )

  const save = useMutation({
    // The endpoint takes a full snapshot, so re-read the stored
    // config at save time and merge the edited fields over that
    // fresh copy — never over the snapshot from page load, which
    // would revert changes made since (e.g. a cert domain).
    mutationFn: async (_s: SubscriptionConfig) => {
      const fresh = await request<PanelConfig>('/api/config')
      const s = fresh.subscription
      if (!s) throw new Error(t('shared.failed'))
      return post<{ listener_error?: string }>('/api/settings/subscription', {
        ...s,
        enabled,
        domain: domain.trim(),
        port: port ?? 0,
        title: title.trim(),
        uri_path: s.uri_path || '/sub',
      })
    },
    onSuccess: (r) => {
      if (r.listener_error) void message.warning(`${t('settings.subscription.listenerError')}: ${friendlyApiError(r.listener_error)}`)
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
          <InputNumber {...localeNumberParserProps} min={0} max={65535} value={port} onChange={setPort} style={{ width: 140 }} />
        </Form.Item>
        <Form.Item label={t('settings.subscription.portalTitle')} help={fa ? 'حداکثر ۶۴ نویسه (سقف سرور)' : 'At most 64 characters (server limit)'}>
          <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={64} showCount />
        </Form.Item>
        <Form.Item label={fa ? 'آدرس فعلی مشترکین (ذخیره‌شده)' : 'Current subscriber address (saved)'}>
          <code dir="ltr" style={{ wordBreak: 'break-all' }}>{cfg?.subscription_origin || t('settings.subscription.noOrigin')}</code>
          {(domain.trim() !== (sub?.domain ?? '') || (port ?? 0) !== (sub?.port ?? 0)) && (
            <div>
              <Typography.Text type="warning">
                {fa
                  ? 'پیش‌نمایش زنده (هنوز ذخیره نشده): '
                  : 'Live preview (not saved yet): '}
              </Typography.Text>
              <code dir="ltr" style={{ wordBreak: 'break-all' }}>
                {domain.trim()
                  ? `${window.location.protocol}//${domain.trim()}${port && port !== 80 && port !== 443 ? `:${port}` : ''}/sub/…`
                  : (fa ? 'بدون دامنه، آدرسی اعلام نمی‌شود' : 'No domain, nothing is advertised')}
              </code>
            </div>
          )}
        </Form.Item>

        <Form.Item label={fa ? 'لوگوی پورتال اشتراک' : 'Subscription portal logo'} help={fa ? 'PNG/JPG/WebP تا ۵۱۲ کیلوبایت' : 'PNG/JPG/WebP, up to 512 KiB'}>
          <Space wrap>
            <img
              src={`/sub-logo?v=${logoVer}`}
              alt=""
              width={48}
              height={48}
              style={{ objectFit: 'contain', borderRadius: 8, display: logoErr ? 'none' : undefined }}
              onLoad={() => setLogoErr(false)}
              onError={() => setLogoErr(true)}
            />
            {logoErr && <Typography.Text type="secondary">{fa ? 'لوگویی فعال نیست' : 'No logo is active'}</Typography.Text>}
            <Upload
              accept="image/png,image/jpeg,image/webp"
              showUploadList={false}
              beforeUpload={(file) => {
                if (file.size > 512 * 1024) {
                  void message.error(fa ? 'لوگو حداکثر ۵۱۲ کیلوبایت باشد' : 'Logo must be at most 512 KiB')
                  return Upload.LIST_IGNORE
                }
                if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
                  void message.error(fa ? 'فقط PNG/JPG/WebP' : 'PNG/JPG/WebP only')
                  return Upload.LIST_IGNORE
                }
                return true
              }}
              customRequest={async ({ file, onSuccess, onError }) => {
                if (logoBusy) return
                setLogoBusy(true)
                const fd = new FormData()
                fd.append('logo', file as File)
                try {
                  const res = await fetch(api('/api/settings/subscription/logo'), {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${getToken()}` },
                    body: fd,
                  })
                  throwIf401(res)
                  if (!res.ok) {
                    const body = await res.json().catch(() => null)
                    throw new Error(friendlyApiError(body?.error ?? res.statusText, res.status))
                  }
                  setLogoErr(false)
                  setLogoVer((v) => v + 1)
                  void message.success(fa ? 'لوگو ذخیره شد' : 'Logo saved')
                  onSuccess?.({})
                } catch (e) {
                  void message.error(errText(e, fa ? 'آپلود نشد' : 'Upload failed'))
                  onError?.(e as Error)
                } finally {
                  setLogoBusy(false)
                }
              }}
            >
              <Button loading={logoBusy} disabled={logoBusy}>{fa ? 'آپلود لوگو' : 'Upload logo'}</Button>
            </Upload>
            <Popconfirm
              title={fa ? 'لوگو حذف شود؟' : 'Remove the logo?'}
              okText={fa ? 'حذف' : 'Remove'}
              okButtonProps={{ danger: true, loading: logoBusy, disabled: logoBusy }}
              cancelText={t('common.cancel')}
              onConfirm={async () => {
                if (logoBusy) return
                setLogoBusy(true)
                try {
                  const res = await fetch(api('/api/settings/subscription/logo'), {
                    method: 'DELETE',
                    headers: { Authorization: `Bearer ${getToken()}` },
                  })
                  throwIf401(res)
                  if (!res.ok) throw new Error(res.statusText)
                  setLogoErr(true)
                  setLogoVer((v) => v + 1)
                  void message.success(fa ? 'لوگو حذف شد' : 'Logo removed')
                } catch (e) {
                  void message.error(errText(e, fa ? 'حذف نشد' : 'Delete failed'))
                } finally {
                  setLogoBusy(false)
                }
              }}
            >
              <Button danger loading={logoBusy} disabled={logoBusy || logoErr} title={logoErr ? (fa ? 'لوگویی فعال نیست' : 'No logo is active') : undefined}>{fa ? 'حذف لوگو' : 'Remove logo'}</Button>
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

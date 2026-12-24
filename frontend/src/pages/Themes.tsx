import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Col, Empty, Input, Popconfirm, Row, Select, Space, Tag, Typography, Upload } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { downloadBlob, post, request } from '../api/client'
import { LoadError, PageHeader } from '../components/ui'
import { copyText, errText } from '../lib/panel'

// Subscription themes: the host panel's 12 built-in templates with a
// live preview, plus import (raw CSS / RMD-THEME-1 JSON / HTML with
// <style>). Activating writes the portal theme CSS server-side.
interface ThemeStyle {
  bg: string
  fg: string
  card: string
  muted: string
  accent: string
  radius: string
  family: string
}
interface BuiltinTheme {
  id: string
  name_fa: string
  name_en: string
  style: ThemeStyle
}
interface ImportedTheme {
  id: string
  name: string
  css: string
  created_at: number
}
interface ThemesData {
  builtin: BuiltinTheme[]
  imported: ImportedTheme[] | null
  active_id: string
  resellers?: Array<{ reseller_id: string; username: string; name?: string; theme_id: string; locked: boolean }>
}

function Preview({ style, fa }: { style: ThemeStyle; fa: boolean }) {
  return (
    <div
      style={{
        background: style.bg,
        color: style.fg,
        borderRadius: 14,
        padding: 14,
        minHeight: 132,
        fontFamily: style.family === 'terminal' ? 'monospace' : undefined,
      }}
    >
      <div style={{ fontWeight: 800, marginBottom: 8 }}>RMD PANEL</div>
      <div style={{ background: style.card, borderRadius: style.radius, padding: 12 }}>
        <div style={{ color: style.muted, fontSize: 12 }}>{fa ? 'اشتراک گیمینگ' : 'Gaming subscription'}</div>
        <div style={{ fontWeight: 700, fontSize: 18 }}>{fa ? 'فعال' : 'Active'} · 30 {fa ? 'روز' : 'days'}</div>
        <div
          style={{
            marginTop: 10,
            background: style.accent,
            color: '#fff',
            borderRadius: 999,
            textAlign: 'center',
            padding: '6px 0',
            fontWeight: 700,
          }}
        >
          {fa ? 'تمدید' : 'Renew'}
        </div>
      </div>
    </div>
  )
}

export default function Themes() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [params] = useSearchParams()
  const tab = params.get('tab') ?? 'builtin'
  const [exporting, setExporting] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [content, setContent] = useState('')
  const themes = useQuery({
    queryKey: ['themes'],
    queryFn: () => request<ThemesData>('/api/settings/themes'),
  })
  const act = useMutation({
    mutationFn: (body: unknown) => post<ThemesData & { theme?: ImportedTheme }>('/api/settings/themes', body),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['themes'] })
      void message.success(L('Done', 'انجام شد'))
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  const exportTheme = async (id: string, label: string) => {
    if (exporting) return
    setExporting(id)
    try {
      const data = await post<unknown>('/api/settings/themes', { action: 'export', id })
      downloadBlob(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), `${label}.rmd-theme.json`)
    } catch (e) {
      void message.error(errText(e, L('Theme download failed', 'دانلود تم انجام نشد')))
    } finally {
      setExporting(null)
    }
  }

  if (tab === 'import') {
    return (
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        <PageHeader title={L('Import theme', 'وارد کردن تم')} subtitle={L('Raw CSS, RMD-THEME-1 JSON, or HTML — scripts and external resources are stripped.', 'CSS خام، JSON با فرمت RMD-THEME-1 یا HTML؛ اسکریپت و منابع خارجی حذف می‌شوند.')} />
        <Card>
          <Space orientation="vertical" size={12} style={{ width: '100%' }}>
            <Input value={name} disabled={themes.isLoading || act.isPending} onChange={(e) => setName(e.target.value)} placeholder={L('Theme name', 'نام تم')} style={{ maxWidth: 360 }} />
            <Input.TextArea
              disabled={themes.isLoading || act.isPending}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              rows={10}
              dir="ltr"
              placeholder={':root{--bg:#0b0618;--ink:#f3eaff;--cyan:#a855f7}'}
            />
            <Space wrap>
              <Upload
                accept=".css,.json,.html,.htm,text/css,application/json,text/html"
                showUploadList={false}
                beforeUpload={async (file) => {
                  if (file.size > 64 * 1024) {
                    void message.error(L('Theme file is too large (max 64 KiB)', 'فایل تم بیش از حد بزرگ است (حداکثر ۶۴ کیلوبایت)'))
                    return false
                  }
                  setContent(await file.text())
                  if (!name) setName(file.name.replace(/\.[^.]+$/, ''))
                  return false
                }}
              >
                <Button>{L('Load from file', 'خواندن از فایل')}</Button>
              </Upload>
              <Button
                type="primary"
                loading={act.isPending}
                disabled={!content.trim() || content.length > 64 * 1024 || act.isPending || themes.isLoading}
                onClick={() =>
                  act.mutate(
                    { action: 'import', name, content },
                    {
                      onSuccess: () => {
                        setName('')
                        setContent('')
                      },
                    },
                  )
                }
              >
                {L('Import', 'وارد کردن')}
              </Button>
            </Space>
          </Space>
        </Card>
        <Card title={L('Imported themes', 'تم‌های واردشده')} loading={themes.isLoading}>
          {themes.error && !themes.data ? (
            <LoadError error={themes.error} onRetry={() => void themes.refetch()} />
          ) : (themes.data?.imported ?? []).length === 0 ? (
            <Empty description={L('No imported themes yet', 'هنوز تمی وارد نشده است')} />
          ) : (
            <Space orientation="vertical" size={10} style={{ width: '100%' }}>
              {(themes.data?.imported ?? []).map((t) => (
                <div key={t.id} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <b style={{ flex: 1 }}>{t.name}</b>
                  {themes.data?.active_id === t.id && <Tag color="green">{L('Active', 'فعال')}</Tag>}
                  <Button size="small" type="primary" loading={act.isPending} disabled={act.isPending} onClick={() => { if (!act.isPending) act.mutate({ action: 'activate', id: t.id }) }}>
                    {L('Activate', 'فعال‌سازی')}
                  </Button>
                  <Button size="small" loading={exporting === t.id} disabled={!!exporting} onClick={() => void exportTheme(t.id, t.name)}>
                    {L('Export', 'خروجی')}
                  </Button>
                  <Button
                    size="small"
                    onClick={async () => {
                      if (await copyText(t.css)) void message.success(L('CSS copied', 'CSS کپی شد'))
                      else void message.error(L('Copy failed', 'کپی نشد'))
                    }}
                  >
                    CSS
                  </Button>
                  <Popconfirm
                    title={L('Delete this theme?', 'این تم حذف شود؟')}
                    okText={L('Delete', 'حذف')}
                    okButtonProps={{ danger: true, loading: act.isPending, disabled: act.isPending }}
                    cancelText={L('Cancel', 'انصراف')}
                    onConfirm={() => { if (!act.isPending) act.mutate({ action: 'delete', id: t.id }) }}
                  >
                    <Button size="small" danger loading={act.isPending} disabled={act.isPending}>
                      {L('Delete', 'حذف')}
                    </Button>
                  </Popconfirm>
                </div>
              ))}
            </Space>
          )}
        </Card>
      </Space>
    )
  }

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <PageHeader
        title={L('Exclusive templates', 'تمپلیت‌های اختصاصی')}
        subtitle={L('Activating a theme restyles the subscription portal immediately.', 'با فعال‌سازی، ظاهر پورتال اشتراک همان لحظه عوض می‌شود.')}
      />
      {themes.error && !themes.data && <LoadError error={themes.error} onRetry={() => void themes.refetch()} />}
      {themes.isLoading && !themes.data && <Card loading />}
      <Row gutter={[16, 16]}>
        {(themes.data?.builtin ?? []).map((t) => (
          <Col key={t.id} xs={24} sm={12} xl={8}>
            <Card
              size="small"
              loading={themes.isLoading}
              title={fa ? t.name_fa : t.name_en}
              extra={themes.data?.active_id === t.id ? <Tag color="green">{L('Active', 'فعال')}</Tag> : undefined}
            >
              <Preview style={t.style} fa={fa} />
              <Space wrap style={{ marginTop: 12 }}>
                <Button type="primary" loading={act.isPending} disabled={act.isPending} onClick={() => { if (!act.isPending) act.mutate({ action: 'activate', id: t.id }) }}>
                  {L('Activate', 'فعال‌سازی')}
                </Button>
                <Button loading={exporting === t.id} disabled={!!exporting} onClick={() => void exportTheme(t.id, t.id)}>{L('Export', 'خروجی')}</Button>
              </Space>
            </Card>
          </Col>
        ))}
      </Row>
      {(themes.data?.resellers ?? []).length > 0 && (
        <Card title={L('Theme per reseller', 'تم اختصاصی هر نماینده')}>
          <Space orientation="vertical" size={10} style={{ width: '100%' }}>
            <Typography.Text type="secondary">
              {L(
                'The assigned theme applies on that reseller’s users’ subscription page instead of the panel theme.',
                'تم اختصاص‌یافته روی صفحهٔ اشتراک کاربران همان نماینده اعمال می‌شود، جای تم کلی پنل.',
              )}
            </Typography.Text>
            {(themes.data?.resellers ?? []).map((r) => (
              <div key={r.reseller_id} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <b style={{ flex: 1, minWidth: 140 }}>
                  {r.name || r.username} <Typography.Text type="secondary">@{r.username}</Typography.Text>
                </b>
                <Select
                  style={{ minWidth: 230 }}
                  value={r.theme_id ?? ''}
                  loading={act.isPending}
                  disabled={act.isPending}
                  onChange={(themeId) => { if (!act.isPending) act.mutate({ action: 'assign', id: themeId, reseller_id: r.reseller_id }) }}
                  options={[
                    { value: '', label: L('Panel default theme', 'تم پیش‌فرض پنل') },
                    ...(themes.data?.builtin ?? []).map((t) => ({ value: t.id, label: fa ? t.name_fa : t.name_en })),
                    ...(themes.data?.imported ?? []).map((t) => ({ value: t.id, label: t.name })),
                  ]}
                />
              </div>
            ))}
          </Space>
        </Card>
      )}
      {(themes.data?.imported ?? []).length > 0 && (
        <Typography.Text type="secondary">
          {L('Imported themes are managed under “Import theme”.', 'تم‌های واردشده در «وارد کردن تم» مدیریت می‌شوند.')}
        </Typography.Text>
      )}
    </Space>
  )
}

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Col, Empty, Input, Popconfirm, Row, Segmented, Select, Space, Tag, Typography, Upload } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { downloadBlob, post, request } from '../api/client'
import { LoadError, PageHeader } from '../components/ui'
import { copyText, errText } from '../lib/panel'
import { contrastRatio, onAccentText } from '../theme'
import type { CSSProperties } from 'react'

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
  owner_reseller_id?: string
}
interface ThemesData {
  builtin: BuiltinTheme[]
  imported: ImportedTheme[] | null
  active_id: string
  resellers?: Array<{ reseller_id: string; username: string; name?: string; theme_id: string; locked: boolean }>
}

// Preview uses the same derived variables themeCSSFor writes to
// the portal, so what is previewed is what subscribers get.
function previewVars(style: ThemeStyle): CSSProperties {
  const mix = (c: string, withC: string, pct: number) => `color-mix(in srgb, ${c} ${pct}%, ${withC})`
  return {
    '--bg': style.bg, '--panel': style.card, '--panel-strong': mix(style.card, style.fg, 88),
    '--sunken': mix(style.bg, style.fg, 92), '--line': mix(style.accent, 'transparent', 34),
    '--line-soft': mix(style.muted, 'transparent', 30), '--ink': style.fg, '--ink-dim': style.muted,
    '--ink-body': mix(style.fg, style.bg, 86), '--cyan': style.accent,
    // Same direction rule as themeCSSFor: the gradient's far end
    // moves away from the button text colour.
    '--cyan-deep': onAccentText(style.accent) === '#041016' ? mix(style.accent, 'white', 78) : mix(style.accent, 'black', 68),
    '--on-accent': onAccentText(style.accent),
    '--radius': style.radius,
  } as CSSProperties
}

function Preview({ style, fa }: { style: ThemeStyle; fa: boolean }) {
  const family: CSSProperties =
    style.family === 'terminal' ? { fontFamily: 'monospace' }
    : style.family === 'glass' ? { backdropFilter: 'blur(14px) saturate(1.5)' }
    : style.family === 'gaming' ? { boxShadow: `0 0 18px ${style.accent}55` }
    : style.family === 'bigcard' ? { padding: 22 }
    : style.family === 'minimal' ? { boxShadow: 'none' }
    : {}
  return (
    <div aria-hidden="true" style={{ ...previewVars(style), background: 'var(--bg)', color: 'var(--ink)', borderRadius: 14, padding: 14, minHeight: 132, ...family }}>
      <div style={{ fontWeight: 800, marginBottom: 8 }}>{fa ? 'اشتراک گیمینگ' : 'Gaming subscription'}</div>
      <div style={{ background: 'var(--panel)', border: '1px solid var(--line)', borderRadius: 'var(--radius)', padding: style.family === 'bigcard' ? 18 : 12 }}>
        <div style={{ color: 'var(--ink-dim)', fontSize: 12 }}>{fa ? 'وضعیت اشتراک' : 'Subscription status'}</div>
        <div style={{ fontWeight: 700, fontSize: style.family === 'clock' ? 24 : 18, color: 'var(--ink-body)' }}>
          {fa ? 'فعال' : 'Active'} · 30 {fa ? 'روز' : 'days'}
        </div>
        <div style={{ marginTop: 10, background: 'linear-gradient(135deg, var(--cyan), var(--cyan-deep))', color: 'var(--on-accent)', borderRadius: 999, textAlign: 'center', padding: '6px 0', fontWeight: 700 }}>
          {fa ? 'ثبت آی‌پی من' : 'Register my IP'}
        </div>
      </div>
    </div>
  )
}


// Imported-theme preview (round 20): activation used to be blind.
// Parse the CSS variables the portal will actually consume and
// render a sample portal at phone and desktop widths, with
// contrast and overflow warnings computed from those variables.
function cssVar(css: string, names: string[]): string {
  for (const n of names) {
    const m = css.match(new RegExp(`${n}\\s*:\\s*([^;}\\n]+)`))
    if (m) return m[1].trim()
  }
  return ''
}
function styleFromImportedCSS(css: string): ThemeStyle {
  return {
    bg: cssVar(css, ['--bg']) || '#02040a',
    fg: cssVar(css, ['--ink']) || '#f8fafc',
    card: cssVar(css, ['--panel', '--card']) || 'rgba(13,20,38,0.85)',
    muted: cssVar(css, ['--ink-dim', '--muted']) || '#94a3b8',
    accent: cssVar(css, ['--cyan', '--accent']) || '#38bdf8',
    radius: cssVar(css, ['--radius']) || '18px',
    family: 'imported',
  }
}
const isHex = (c: string) => /^#[0-9a-fA-F]{6}$/.test(c.trim())

function ImportedPreview({ css, name, fa }: { css: string; name: string; fa: boolean }) {
  const [width, setWidth] = useState<'mobile' | 'desktop'>('mobile')
  const style = styleFromImportedCSS(css)
  const warnings: string[] = []
  if (isHex(style.fg) && isHex(style.bg) && contrastRatio(style.fg, style.bg) < 4.5)
    warnings.push(fa ? `کنتراست متن اصلی روی پس‌زمینه کم است (${contrastRatio(style.fg, style.bg).toFixed(2)}:۱، حداقل ۴٫۵:۱)` : `Main text contrast on the background is low (${contrastRatio(style.fg, style.bg).toFixed(2)}:1, minimum 4.5:1)`)
  if (isHex(style.muted) && isHex(style.bg) && contrastRatio(style.muted, style.bg) < 3)
    warnings.push(fa ? 'کنتراست متن کم‌رنگ روی پس‌زمینه خیلی کم است' : 'Muted text contrast on the background is very low')
  if (isHex(style.accent) && contrastRatio(onAccentText(style.accent), style.accent) < 4.5)
    warnings.push(fa ? 'متن روی دکمهٔ اصلی خوانایی کافی ندارد' : 'Text on the primary button is not readable enough')
  if (!cssVar(css, ['--bg']) || !cssVar(css, ['--ink']))
    warnings.push(fa ? 'این CSS متغیر --bg یا --ink ندارد؛ بخشی از پورتال با رنگ پیش‌فرض می‌ماند' : 'This CSS has no --bg or --ink; part of the portal keeps default colours')
  if (name.split(/\s+/).some((w) => w.length > 24))
    warnings.push(fa ? 'نام تم واژهٔ خیلی بلند بدون فاصله دارد و در موبایل ممکن است سرریز شود' : 'The theme name has a very long unbroken word and may overflow on mobile')
  const px = width === 'mobile' ? 320 : 720
  return (
    <Space orientation="vertical" size={8} style={{ width: '100%', minWidth: 0 }}>
      <Segmented
        aria-label={fa ? 'عرض پیش‌نمایش' : 'Preview width'}
        value={width}
        onChange={(v) => setWidth(v as 'mobile' | 'desktop')}
        options={[
          { value: 'mobile', label: fa ? 'موبایل ۳۲۰' : 'Mobile 320' },
          { value: 'desktop', label: fa ? 'دسکتاپ' : 'Desktop' },
        ]}
      />
      {warnings.map((w) => <Alert key={w} type="warning" showIcon title={w} />)}
      <div style={{ overflowX: 'auto', maxWidth: '100%' }}>
        <div aria-hidden="true" style={{ ...previewVars(style), width: px, maxWidth: '100%', background: 'var(--bg)', color: 'var(--ink)', borderRadius: 14, padding: 14 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
            <b style={{ overflowWrap: 'anywhere', minWidth: 0 }}>{name || (fa ? 'برند نمونه' : 'Sample brand')}</b>
            <span style={{ color: 'var(--cyan)', border: '1px solid var(--line)', borderRadius: 999, padding: '0 8px', fontSize: 12 }}>{fa ? 'فعال' : 'Active'}</span>
          </div>
          <div style={{ background: 'var(--panel)', border: '1px solid var(--line)', borderRadius: 'var(--radius)', padding: 12, marginBottom: 10 }}>
            <div style={{ color: 'var(--ink-dim)', fontSize: 12 }}>{fa ? 'IP شناسایی‌شده' : 'Detected IP'}</div>
            <div dir="ltr" style={{ fontWeight: 800, overflowWrap: 'anywhere' }}>203.0.113.9</div>
            <div style={{ color: 'var(--ink-dim)', fontSize: 12, marginTop: 8 }}>{fa ? 'حجم مصرفی' : 'Traffic'}: 12.50 GB / 50.0 GB</div>
            <div style={{ height: 10, borderRadius: 999, background: 'var(--sunken)', marginTop: 4 }}>
              <div style={{ width: '25%', height: '100%', borderRadius: 999, background: 'var(--cyan)' }} />
            </div>
            <div style={{ marginTop: 10, background: 'linear-gradient(135deg, var(--cyan), var(--cyan-deep))', color: 'var(--on-accent)', borderRadius: 999, textAlign: 'center', padding: '6px 0', fontWeight: 700 }}>
              {fa ? 'ثبت آی‌پی من' : 'Register my IP'}
            </div>
          </div>
          <div style={{ background: 'var(--panel)', border: '1px solid var(--line)', borderRadius: 'var(--radius)', padding: 12 }}>
            <div style={{ color: 'var(--ink-dim)', fontSize: 12 }}>Primary DNS</div>
            <div dir="ltr" style={{ fontWeight: 700, overflowWrap: 'anywhere' }}>198.51.100.53</div>
            <div style={{ color: 'var(--ink-dim)', fontSize: 12, marginTop: 6 }}>{fa ? 'نام میزبان Private DNS' : 'Private DNS hostname'}</div>
            <div dir="ltr" style={{ fontWeight: 700, overflowWrap: 'anywhere' }}>dns.example.com</div>
          </div>
        </div>
      </div>
    </Space>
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
  const [previewFor, setPreviewFor] = useState<string | null>(null)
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
            <div>
              <label htmlFor="theme-import-name">{L('Theme name', 'نام تم')}</label>
              <Input id="theme-import-name" value={name} disabled={themes.isLoading || act.isPending} onChange={(e) => setName(e.target.value)} placeholder={L('Theme name', 'نام تم')} style={{ maxWidth: 360, display: 'block', marginTop: 6 }} />
            </div>
            <label htmlFor="theme-import-content">{L('Theme CSS / JSON / HTML', 'CSS یا JSON یا HTML تم')}</label>
            <Input.TextArea
              id="theme-import-content"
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
                disabled={act.isPending || themes.isLoading}
                beforeUpload={async (file) => {
                  // While an import is in flight its success handler
                  // clears name/content; loading a fresh file now
                  // would have that file wiped by the old import.
                  if (act.isPending) return false
                  if (file.size > 64 * 1024) {
                    void message.error(L('Theme file is too large (max 64 KiB)', 'فایل تم بیش از حد بزرگ است (حداکثر ۶۴ کیلوبایت)'))
                    return false
                  }
                  try {
                    setContent(await file.text())
                  } catch {
                    void message.error(L('Theme file could not be read', 'فایل تم خوانده نشد'))
                    return false
                  }
                  if (!name) setName(file.name.replace(/\.[^.]+$/, ''))
                  return false
                }}
              >
                <Button disabled={act.isPending || themes.isLoading}>{L('Load from file', 'خواندن از فایل')}</Button>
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
            {content.trim() && (
              <>
                <Typography.Text strong>{L('Portal preview before importing', 'پیش‌نمایش پورتال پیش از وارد کردن')}</Typography.Text>
                <ImportedPreview css={content} name={name} fa={fa} />
              </>
            )}
          </Space>
        </Card>
        <Card title={L('Imported themes', 'تم‌های واردشده')} loading={themes.isLoading} extra={themes.data?.active_id ? <Button size="small" loading={act.isPending} disabled={act.isPending} onClick={() => act.mutate({ action: 'activate', id: '' })}>{L('Back to panel default', 'برگشت به پیش‌فرض پنل')}</Button> : undefined}>
          {themes.error && !themes.data ? (
            <LoadError error={themes.error} onRetry={() => void themes.refetch()} />
          ) : (themes.data?.imported ?? []).length === 0 ? (
            <Empty description={L('No imported themes yet', 'هنوز تمی وارد نشده است')} />
          ) : (
            <Space orientation="vertical" size={10} style={{ width: '100%' }}>
              {(themes.data?.imported ?? []).map((t) => (
                <div key={t.id} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', minWidth: 0 }}>
                  <b style={{ flex: '1 1 160px', minWidth: 0, overflowWrap: 'anywhere' }}>{t.name}</b>
                  {t.owner_reseller_id && <Tag color="purple">{L('Reseller theme', 'تم نماینده')}</Tag>}
                  <Button size="small" aria-expanded={previewFor === t.id} onClick={() => setPreviewFor(previewFor === t.id ? null : t.id)}>
                    {L('Preview', 'پیش‌نمایش')}
                  </Button>
                  {themes.data?.active_id === t.id && <Tag color="green">{L('Active', 'فعال')}</Tag>}
                  <Popconfirm title={L(`Activate theme “${t.name}”? The subscription portal restyles immediately.`, `تم «${t.name}» فعال شود؟ ظاهر پورتال اشتراک همان لحظه عوض می‌شود.`)} okText={L('Activate', 'فعال‌سازی')} cancelText={L('Cancel', 'انصراف')} disabled={themes.data?.active_id === t.id || !!t.owner_reseller_id} onConfirm={() => { if (!act.isPending) act.mutate({ action: 'activate', id: t.id }) }}>
                    <Button size="small" type="primary" loading={act.isPending} disabled={act.isPending || themes.data?.active_id === t.id || !!t.owner_reseller_id} aria-label={`${L('Activate', 'فعال‌سازی')}: ${t.name}`}>
                      {themes.data?.active_id === t.id ? L('Active', 'فعال') : L('Activate', 'فعال‌سازی')}
                    </Button>
                  </Popconfirm>
                  <Button size="small" loading={exporting === t.id} disabled={!!exporting || !!t.owner_reseller_id} onClick={() => void exportTheme(t.id, t.name)}>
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
                  {previewFor === t.id && (
                    <div style={{ flexBasis: '100%', minWidth: 0 }}>
                      <ImportedPreview css={t.css} name={t.name} fa={fa} />
                    </div>
                  )}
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
                <Popconfirm title={L(`Activate theme “${t.name_en}”? The subscription portal restyles immediately.`, `تم «${t.name_fa}» فعال شود؟ ظاهر پورتال اشتراک همان لحظه عوض می‌شود.`)} okText={L('Activate', 'فعال‌سازی')} cancelText={L('Cancel', 'انصراف')} disabled={themes.data?.active_id === t.id} onConfirm={() => { if (!act.isPending) act.mutate({ action: 'activate', id: t.id }) }}>
                  <Button type="primary" loading={act.isPending} disabled={act.isPending || themes.data?.active_id === t.id} aria-label={`${L('Activate', 'فعال‌سازی')}: ${fa ? t.name_fa : t.name_en}`}>
                    {themes.data?.active_id === t.id ? L('Active', 'فعال') : L('Activate', 'فعال‌سازی')}
                  </Button>
                </Popconfirm>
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
                  aria-label={`${L('Theme for reseller', 'تم نماینده')}: ${r.name || r.username}`}
                  style={{ minWidth: 230 }}
                  value={r.theme_id ?? ''}
                  loading={act.isPending}
                  disabled={act.isPending}
                  onChange={(themeId) => { if (!act.isPending) act.mutate({ action: 'assign', id: themeId, reseller_id: r.reseller_id }) }}
                  options={[
                    { value: '', label: L('Panel default theme', 'تم پیش‌فرض پنل') },
                    ...(themes.data?.builtin ?? []).map((t) => ({ value: t.id, label: fa ? t.name_fa : t.name_en })),
                    ...(themes.data?.imported ?? []).filter((t) => !t.owner_reseller_id || t.owner_reseller_id === r.reseller_id).map((t) => ({ value: t.id, label: t.name })),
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

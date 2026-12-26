import { Alert, App, Button, Card, ColorPicker, Input, Select, Typography } from 'antd'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post } from '../../../api/client'
import type { PanelBrand } from '../../../api/types'
import { errText, usePanelBrand, useSeedOnStoredChange } from '../../../lib/panel'
import { LoadError } from '../../../components/ui'
import { contrastRatio, useMode } from '../../../theme'

// Panel branding: neon colour, slogan, language (Settings > General / Brand).
export default function BrandSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const { applyBrand, mode } = useMode()
  const brand = usePanelBrand()
  const [neon, setNeon] = useState('#22d3ee')
  const [slogan, setSlogan] = useState('')
  useSeedOnStoredChange(
    brand.data
      ? { neon: brand.data.customer_neon_color || brand.data.neon_color, slogan: brand.data.slogan ?? '' }
      : {},
    (key, value) => (key === 'neon' ? setNeon(value) : setSlogan(value)),
    (key) => (key === 'neon' ? neon : slogan),
  )

  const saveBrand = useMutation({
    mutationFn: (body: unknown) => post<PanelBrand>('/api/settings/panel', body),
    onSuccess: (b) => {
      applyBrand(b)
      qc.setQueryData(['panel-brand'], b)
      void message.success(L('Saved', 'ذخیره شد'))
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })

  return (
    <Card title={L('Panel branding', 'برند پنل')} loading={brand.isLoading}>
      {brand.error && !brand.data && <LoadError error={brand.error} onRetry={() => void brand.refetch()} />}
      <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Neon colour', 'رنگ نئون')}</Typography.Text>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 6, flexWrap: 'wrap' }}>
            <ColorPicker value={neon} disabled={!brand.data || saveBrand.isPending} onChange={(c) => setNeon(c.toHexString())} showText />
            <Button type="text" size="small" loading={saveBrand.isPending} disabled={!brand.data || saveBrand.isPending} onClick={() => saveBrand.mutate({ neon_color: '' }, {
                // The seed hook preserves unsaved typing, so after a
                // reset it would keep the picker (and the contrast
                // warning) on the unsaved colour. Land the form on
                // the colour the server now reports as active.
                onSuccess: (b) => setNeon(b.customer_neon_color || b.neon_color || b.default_neon_color),
              })}>
              {L('Use default colour', 'رنگ پیش‌فرض')}
            </Button>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {L('Default', 'پیش‌فرض')}: {brand.data?.default_neon_color}
            </Typography.Text>
          </div>
          {contrastRatio(neon, mode === 'light' ? '#ffffff' : '#0b0d10') < 3 && (
            <Alert type="warning" showIcon style={{ marginTop: 10 }}
              title={L('Low contrast neon: links and selected items may be hard to read in this theme. The panel darkens/lightens link colour automatically, but a stronger neon reads better.',
                'نئون کم‌کنتراست است: لینک و مورد انتخاب‌شده در این تم سخت خوانده می‌شود. پنل رنگ لینک را خودکار تنظیم می‌کند، ولی نئون پررنگ‌تر خواناتر است.')} />
          )}
        </div>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Slogan', 'شعار')}</Typography.Text>
          <Input
            placeholder={L('Slogan under RMD PANEL', 'شعار زیر RMD PANEL')}
            value={slogan}
            disabled={!brand.data || saveBrand.isPending}
            maxLength={120}
            onChange={(e) => setSlogan(e.target.value)}
            style={{ marginTop: 6 }}
          />
        </div>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Panel language', 'زبان پنل')}</Typography.Text>
          <Select
            aria-label={L('Panel language', 'زبان پنل')}
            disabled={!brand.data || saveBrand.isPending}
            value={fa ? 'fa' : 'en'}
            style={{ width: '100%', marginTop: 6 }}
            options={[
              { value: 'en', label: 'English' },
              { value: 'fa', label: 'فارسی' },
            ]}
            onChange={(language) => {
              const prev = i18n.language
              try {
                localStorage.setItem('wpdns_ui_lang', language)
              } catch {
                /* storage blocked */
              }
              void i18n.changeLanguage(language)
              saveBrand.mutate(
                { language },
                {
                  onError: () => {
                    try {
                      localStorage.setItem('wpdns_ui_lang', prev)
                    } catch {
                      /* storage blocked */
                    }
                    void i18n.changeLanguage(prev)
                    void message.error(L('Language was not saved', 'زبان ذخیره نشد'))
                  },
                },
              )
            }}
          />
        </div>
        <div>
          <Button type="primary" loading={saveBrand.isPending} disabled={!brand.data || saveBrand.isPending} onClick={() => saveBrand.mutate({ neon_color: neon, slogan: slogan.trim() })}>
            {L('Save', 'ذخیره')}
          </Button>
        </div>
      </div>
    </Card>
  )
}

import { App, Button, Card, ColorPicker, Input, Select, Typography } from 'antd'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post } from '../../../api/client'
import type { PanelBrand } from '../../../api/types'
import { errText, usePanelBrand } from '../../../lib/panel'
import { useMode } from '../../../theme'

// Panel branding: neon colour, slogan, language (Settings > General / Brand).
export default function BrandSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const { applyBrand } = useMode()
  const brand = usePanelBrand()
  const [neon, setNeon] = useState('#22d3ee')
  const [slogan, setSlogan] = useState('')
  useEffect(() => {
    if (brand.data) {
      setNeon(brand.data.customer_neon_color || brand.data.neon_color)
      setSlogan(brand.data.slogan ?? '')
    }
  }, [brand.data])

  const saveBrand = useMutation({
    mutationFn: (body: unknown) => post<PanelBrand>('/api/settings/panel', body),
    onSuccess: (b) => {
      applyBrand(b)
      qc.setQueryData(['panel-brand'], b)
      void message.success(L('Saved', 'ذخیره شد'))
    },
    onError: (e) => void message.error(errText(e, 'Failed')),
  })

  return (
    <Card title={L('Panel branding', 'برند پنل')} loading={brand.isLoading}>
      <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Neon colour', 'رنگ نئون')}</Typography.Text>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 6, flexWrap: 'wrap' }}>
            <ColorPicker value={neon} onChange={(c) => setNeon(c.toHexString())} showText />
            <Button type="text" size="small" loading={saveBrand.isPending} onClick={() => saveBrand.mutate({ neon_color: '' })}>
              {L('Use default colour', 'رنگ پیش‌فرض')}
            </Button>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {L('Default', 'پیش‌فرض')}: {brand.data?.default_neon_color}
            </Typography.Text>
          </div>
        </div>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Slogan', 'شعار')}</Typography.Text>
          <Input
            placeholder={L('Slogan under RMD PANEL', 'شعار زیر RMD PANEL')}
            value={slogan}
            maxLength={120}
            onChange={(e) => setSlogan(e.target.value)}
            style={{ marginTop: 6 }}
          />
        </div>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Panel language', 'زبان پنل')}</Typography.Text>
          <Select
            value={fa ? 'fa' : 'en'}
            style={{ width: '100%', marginTop: 6 }}
            options={[
              { value: 'en', label: 'English' },
              { value: 'fa', label: 'فارسی' },
            ]}
            onChange={(language) => saveBrand.mutate({ language })}
          />
        </div>
        <div>
          <Button type="primary" loading={saveBrand.isPending} onClick={() => saveBrand.mutate({ neon_color: neon, slogan })}>
            {L('Save', 'ذخیره')}
          </Button>
        </div>
      </div>
    </Card>
  )
}

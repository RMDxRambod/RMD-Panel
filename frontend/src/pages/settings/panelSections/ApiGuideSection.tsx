import { Card, Collapse, Empty, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { LoadError } from '../../../components/ui'
import { useSalesBot } from '../../../lib/panel'

// The long sales-bot API guide. Advanced settings only — it used to sit at
// the bottom of the crowded panel tab.
export default function ApiGuideSection() {
  const { t, i18n } = useTranslation()
  const bot = useSalesBot()
  if (bot.error && !bot.data)
    return <LoadError error={bot.error} onRetry={() => void bot.refetch()} />
  if (!bot.data) return <Card size="small" loading />
  const guide = i18n.language === 'fa' ? bot.data.api_guide_fa : bot.data.api_guide_en || bot.data.api_guide_fa
  if (!guide)
    return (
      <Card size="small">
        <Empty description={t('settings.apiGuide')} />
      </Card>
    )
  return (
    <Card size="small">
      <Collapse
        ghost
        items={[
          {
            key: 'api-guide',
            label: t('settings.apiGuide'),
            children: (
              <>
                <Typography.Paragraph dir={i18n.language === 'fa' ? 'rtl' : 'ltr'} type="secondary" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, textAlign: 'start' }}>
                  {guide}
                </Typography.Paragraph>
              </>
            ),
          },
        ]}
      />
    </Card>
  )
}

import { Alert, Card, Collapse, Empty, Typography } from 'antd'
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
  if (!bot.data.api_guide_fa)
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
                {i18n.language !== 'fa' && (
                  <Alert type="info" showIcon style={{ marginBottom: 12 }} title="This guide is currently available in Persian only." />
                )}
                <Typography.Paragraph dir="rtl" type="secondary" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, textAlign: 'start' }}>
                  {bot.data.api_guide_fa}
                </Typography.Paragraph>
              </>
            ),
          },
        ]}
      />
    </Card>
  )
}

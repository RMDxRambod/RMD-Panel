import { Card, Collapse, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { useSalesBot } from '../../../lib/panel'

// The long sales-bot API guide. Advanced settings only — it used to sit at
// the bottom of the crowded panel tab.
export default function ApiGuideSection() {
  const { t } = useTranslation()
  const bot = useSalesBot()
  if (!bot.data?.api_guide_fa) return null
  return (
    <Card size="small" loading={bot.isLoading}>
      <Collapse
        ghost
        items={[
          {
            key: 'api-guide',
            label: t('settings.apiGuide'),
            children: (
              <Typography.Paragraph type="secondary" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0 }}>
                {bot.data.api_guide_fa}
              </Typography.Paragraph>
            ),
          },
        ]}
      />
    </Card>
  )
}

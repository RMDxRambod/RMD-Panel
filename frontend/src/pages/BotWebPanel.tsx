import { Space } from 'antd'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '../components/ui'
import SalesBotSection from './settings/panelSections/SalesBotSection'

// The bot web panel (last sidebar item, like the host panel): the real
// sales-bot surface on its own route — bot status/connect, sale packages,
// recent orders, card-to-card payment and bot texts. It renders the same
// section Settings > Sales bot renders, so both entries edit one bot.
export default function BotWebPanel() {
  const { t } = useTranslation()
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%', minWidth: 0 }}>
      <PageHeader title={t('nav.botWebPanel')} subtitle={t('settings.tabs.bot')} />
      <SalesBotSection />
    </Space>
  )
}

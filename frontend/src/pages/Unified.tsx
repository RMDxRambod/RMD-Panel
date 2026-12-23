import { Alert, Card, Space, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

const fa = (lang: string) => lang.startsWith('fa')

export function Servers() {
  const { i18n } = useTranslation()
  const f = fa(i18n.language)
  return <Space direction="vertical" size={16} style={{ width: '100%' }}>
    <Typography.Title level={3}>{f ? 'سرورها' : 'Servers'}</Typography.Title>
    <Card title={f ? 'همین سرور (نود داخلی)' : 'This server (built-in node)'}>
      <p>{f ? 'پنل سرور خودش موتور DNS گیمینگ است؛ کاربر DNS همین IP سرور را می‌گیرد و نصب نود جدا روی همان IP لازم نیست.' : 'The server panel is itself the gaming DNS engine; users get this server IP as DNS and no separate node is needed on the same IP.'}</p>
      <p>{f ? 'برای نود جدا برای پنل هاست روی همین سرور، اول پنل را با --with-node نصب کنید تا موتور داخلی خاموش شود، بعد نصب‌کننده نود را بزنید.' : 'For a separate node for the host panel on this server, install the panel with --with-node first, then run the node installer.'}</p>
      <Space><Link to="/overview">{f ? 'وضعیت و مصرف' : 'Status & usage'}</Link><Link to="/settings">{f ? 'تنظیمات پیشرفته' : 'Advanced settings'}</Link></Space>
    </Card>
  </Space>
}

export function Resellers() {
  const { i18n } = useTranslation()
  const f = fa(i18n.language)
  return <Space direction="vertical" size={16} style={{ width: '100%' }}>
    <Typography.Title level={3}>{f ? 'نماینده‌ها' : 'Resellers'}</Typography.Title>
    <Alert type="info" showIcon message={f ? 'نماینده، کیف پول پنل، فروش پنل و مینی‌اپ در پنل هاست مدیریت می‌شود؛ در پنل سرور کاربران و فروش اشتراک همین‌جا هستند.' : 'Resellers, panel wallet, panel sales and the mini-app are managed in the host panel; users and subscription sales live here.'} />
    <Card><Space direction="vertical">
      <Link to="/clients">{f ? 'کاربران' : 'Users'}</Link>
      <Link to="/sales">{f ? 'فروش و ربات' : 'Sales & bot'}</Link>
      <Link to="/servers">{f ? 'سرورها' : 'Servers'}</Link>
    </Space></Card>
  </Space>
}

import { DeleteOutlined } from '@ant-design/icons'
import { App, Button, Card, Form, Grid, Input, Popconfirm, Select, Space, Switch, Table, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { post, request } from '../../../api/client'
import type { PanelAdmin } from '../../../api/types'
import { errText, useMe } from '../../../lib/panel'
import { LoadError } from '../../../components/ui'

// Staff accounts (Settings > Admins).
export default function AdminsSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message, modal } = App.useApp()
  const { data: me } = useMe()
  const mobile = !Grid.useBreakpoint().md
  const qc = useQueryClient()

  const admins = useQuery({
    queryKey: ['admins'],
    queryFn: () => request<{ admins: PanelAdmin[] }>('/api/admins'),
  })
  const [adminForm] = Form.useForm()
  const adminAct = useMutation({
    mutationFn: async (fn: () => Promise<unknown>) => fn(),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['admins'] })
      void message.success(L('Saved', 'ذخیره شد'))
    },
    onError: (e) => void message.error(errText(e, 'Failed')),
  })

  const pending = adminAct.isPending
  const actOn = (a: PanelAdmin, fn: () => Promise<unknown>, selfWarning?: string) => {
    if (pending) return
    const run = () => adminAct.mutate(fn)
    if (selfWarning && me?.username === a.username) {
      modal.confirm({
        title: selfWarning,
        okText: L('Yes, do it', 'بله، انجام بده'),
        cancelText: L('Cancel', 'انصراف'),
        okButtonProps: { danger: true },
        onOk: run,
      })
    } else run()
  }
  const adminUrl = (a: PanelAdmin) => `/api/admins/${encodeURIComponent(a.username)}`

  return (
    <Card title={L('Staff accounts', 'حساب‌های مدیران')} loading={admins.isLoading}>
      {admins.error && !admins.data && <LoadError error={admins.error} onRetry={() => void admins.refetch()} />}
      <Table<PanelAdmin>
        rowKey="username"
        size="small"
        pagination={false}
        tableLayout="fixed"
        dataSource={admins.data?.admins ?? []}
        columns={[
          {
            title: L('Username', 'نام کاربری'),
            dataIndex: 'username',
            render: (username: string) => <span style={{ overflowWrap: 'anywhere' }}>{username}</span>,
          },
          {
            title: L('Role', 'نقش'),
            width: mobile ? 98 : 118,
            render: (_, a) =>
              a.primary ? (
                <Typography.Text type="secondary" style={{ overflowWrap: 'anywhere' }}>
                  admin · {L('primary', 'اصلی')}
                </Typography.Text>
              ) : (
                <Select
                  size="small"
                  disabled={pending}
                  value={a.role}
                  style={{ width: mobile ? 'min(88px, 27vw)' : 112 }}
                  options={['admin', 'operator', 'viewer'].map((r) => ({ value: r, label: r }))}
                  onChange={(role) =>
                    actOn(
                      a,
                      () => request(adminUrl(a), { method: 'PUT', body: JSON.stringify({ role }) }),
                      role !== 'admin'
                        ? L('This is your own account. Demoting yourself removes your admin access immediately. Continue?', 'این حساب خود شماست؛ با پایین‌آوردن نقش، دسترسی مدیریتی‌تان همین حالا قطع می‌شود. ادامه می‌دهید؟')
                        : undefined,
                    )
                  }
                />
              ),
          },
          {
            title: L('Enabled', 'فعال'),
            width: mobile ? 54 : 62,
            render: (_, a) => (
              <Switch
                size="small"
                checked={a.enabled}
                disabled={a.primary || pending}
                loading={pending}
                onChange={(enabled) =>
                  actOn(
                    a,
                    () => request(adminUrl(a), { method: 'PUT', body: JSON.stringify({ enabled }) }),
                    !enabled
                      ? L('This is your own account. Disabling it signs you out and locks you out. Continue?', 'این حساب خود شماست؛ غیرفعال‌کردنش شما را بیرون می‌اندازد و قفل می‌کند. ادامه می‌دهید؟')
                      : undefined,
                  )
                }
              />
            ),
          },
          {
            title: '',
            width: mobile ? 36 : 52,
            render: (_, a) =>
              !a.primary && (
                <Popconfirm
                  title={
                    me?.username === a.username
                      ? L(`Delete your own account “${a.username}”? You will be signed out and locked out.`, `حساب خودتان «${a.username}» حذف شود؟ بیرون انداخته و قفل می‌شوید.`)
                      : L(`Delete admin “${a.username}”?`, `مدیر «${a.username}» حذف شود؟`)
                  }
                  okText={L('Yes, delete', 'بله، حذف کن')}
                  cancelText={L('Cancel', 'انصراف')}
                  okButtonProps={{ danger: true, loading: adminAct.isPending, disabled: adminAct.isPending }}
                  onConfirm={() => {
                    if (!adminAct.isPending)
                      adminAct.mutate(() => request(adminUrl(a), { method: 'DELETE' }))
                  }}
                >
                  <Button type="text" danger icon={<DeleteOutlined />} loading={adminAct.isPending} disabled={adminAct.isPending} aria-label={L('Delete', 'حذف')} />
                </Popconfirm>
              ),
          },
        ]}
      />
      <Form
        form={adminForm}
        layout="vertical"
        style={{ marginTop: 20, maxWidth: 520 }}
        onFinish={(v) =>
          adminAct.mutate(async () => {
            await post('/api/admins', v)
            adminForm.resetFields()
          })
        }
      >
        <Space wrap align="start" style={{ display: 'flex' }} styles={{ item: { flex: '1 1 160px' } }}>
          <Form.Item name="username" label={L('Username', 'نام کاربری')} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="password" label={L('Password', 'رمز عبور')} rules={[{ required: true, min: 10, message: L('Password must be at least 10 characters', 'رمز عبور باید حداقل ۱۰ نویسه باشد') }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="role" label={L('Role', 'نقش')} initialValue="operator">
            <Select options={['admin', 'operator', 'viewer'].map((r) => ({ value: r, label: r }))} />
          </Form.Item>
        </Space>
        <Button type="primary" htmlType="submit" loading={adminAct.isPending} disabled={adminAct.isPending}>
          {L('Add admin', 'افزودن مدیر')}
        </Button>
      </Form>
    </Card>
  )
}

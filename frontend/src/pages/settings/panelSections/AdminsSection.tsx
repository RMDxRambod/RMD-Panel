import { DeleteOutlined } from '@ant-design/icons'
import { App, Button, Card, Form, Grid, Input, Popconfirm, Select, Space, Switch, Table, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { post, request } from '../../../api/client'
import type { PanelAdmin } from '../../../api/types'
import { errText } from '../../../lib/panel'
import { LoadError } from '../../../components/ui'

// Staff accounts (Settings > Admins).
export default function AdminsSection() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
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
                  value={a.role}
                  style={{ width: mobile ? 'min(88px, 27vw)' : 112 }}
                  options={['admin', 'operator', 'viewer'].map((r) => ({ value: r, label: r }))}
                  onChange={(role) =>
                    adminAct.mutate(() =>
                      request(`/api/admins/${a.username}`, { method: 'PUT', body: JSON.stringify({ role }) }),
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
                disabled={a.primary}
                onChange={(enabled) =>
                  adminAct.mutate(() =>
                    request(`/api/admins/${a.username}`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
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
                  title={L(`Delete admin “${a.username}”?`, `مدیر «${a.username}» حذف شود؟`)}
                  okText={L('Yes, delete', 'بله، حذف کن')}
                  cancelText={L('Cancel', 'انصراف')}
                  okButtonProps={{ danger: true, loading: adminAct.isPending, disabled: adminAct.isPending }}
                  onConfirm={() => {
                    if (!adminAct.isPending)
                      adminAct.mutate(() => request(`/api/admins/${a.username}`, { method: 'DELETE' }))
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
          <Form.Item name="password" label={L('Password', 'رمز عبور')} rules={[{ required: true }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="role" label={L('Role', 'نقش')} initialValue="operator">
            <Select options={['admin', 'operator', 'viewer'].map((r) => ({ value: r, label: r }))} />
          </Form.Item>
        </Space>
        <Button type="primary" htmlType="submit" loading={adminAct.isPending}>
          {L('Add admin', 'افزودن مدیر')}
        </Button>
      </Form>
    </Card>
  )
}

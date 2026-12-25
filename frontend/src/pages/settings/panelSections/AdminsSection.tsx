import { DeleteOutlined } from '@ant-design/icons'
import { App, Button, Card, Form, Grid, Input, Popconfirm, Select, Space, Switch, Table, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../../../api/client'
import type { PanelAdmin } from '../../../api/types'
import { useMe } from '../../../lib/panel'
import ReauthModal, { type Reauth } from '../../../components/ReauthModal'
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
    // Errors surface inside ReauthModal (every action below is gated
    // by it: the server requires current_password + TOTP when on).
  })
  // Pending sensitive action waiting for password (+ TOTP) confirmation.
  const [reauthFor, setReauthFor] = useState<{
    title: string
    danger?: boolean
    run: (r: Reauth) => Promise<unknown>
  } | null>(null)

  const pending = adminAct.isPending
  const actOn = (a: PanelAdmin, title: string, fn: (r: Reauth) => Promise<unknown>, selfWarning?: string) => {
    if (pending) return
    const run = () => setReauthFor({ title, run: fn })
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
  const roleLabel = (r: string) =>
    r === 'admin' ? L('Admin', 'مدیر') : r === 'operator' ? L('Operator', 'اپراتور') : r === 'viewer' ? L('Viewer', 'مشاهده‌گر') : r
  const roleOptions = ['admin', 'operator', 'viewer'].map((r) => ({ value: r, label: roleLabel(r) }))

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
                  {roleLabel('admin')} · {L('primary', 'اصلی')}
                </Typography.Text>
              ) : (
                <Select
                  size="small"
                  disabled={pending}
                  value={a.role}
                  aria-label={`${L('Role of', 'نقش')} ${a.username}`}
                  style={{ width: mobile ? 'min(88px, 27vw)' : 112 }}
                  options={roleOptions}
                  onChange={(role) =>
                    actOn(
                      a,
                      L(`Change role of “${a.username}” to ${roleLabel(role)}`, `تغییر نقش «${a.username}» به ${roleLabel(role)}`),
                      (r) => request(adminUrl(a), { method: 'PUT', body: JSON.stringify({ role, ...r }) }),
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
                aria-label={`${L('Enabled', 'فعال بودن')} ${a.username}`}
                disabled={a.primary || pending}
                loading={pending}
                onChange={(enabled) =>
                  actOn(
                    a,
                    enabled
                      ? L(`Enable “${a.username}”`, `فعال‌کردن «${a.username}»`)
                      : L(`Disable “${a.username}”`, `غیرفعال‌کردن «${a.username}»`),
                    (r) => request(adminUrl(a), { method: 'PUT', body: JSON.stringify({ enabled, ...r }) }),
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
                      setReauthFor({
                        title: L(`Delete admin “${a.username}”`, `حذف مدیر «${a.username}»`),
                        danger: true,
                        run: (r) => request(adminUrl(a), { method: 'DELETE', body: JSON.stringify({ ...r }) }),
                      })
                  }}
                >
                  <Button type="text" danger icon={<DeleteOutlined />} loading={adminAct.isPending} disabled={adminAct.isPending} aria-label={`${L('Delete admin', 'حذف مدیر')}: ${a.username}`} />
                </Popconfirm>
              ),
          },
        ]}
      />
      <Form
        form={adminForm}
        layout="vertical"
        style={{ marginTop: 20, maxWidth: 520 }}
        onFinish={(v) => {
          if (adminAct.isPending) return
          setReauthFor({
            title: L(`Add admin “${v.username}”`, `افزودن مدیر «${v.username}»`),
            run: async (r) => {
              await post('/api/admins', { ...v, ...r })
              adminForm.resetFields()
            },
          })
        }}
      >
        <Space wrap align="start" style={{ display: 'flex' }} styles={{ item: { flex: '1 1 160px' } }}>
          <Form.Item name="username" label={L('Username', 'نام کاربری')} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="password" label={L('Password', 'رمز عبور')} rules={[{ required: true, min: 10, message: L('Password must be at least 10 characters', 'رمز عبور باید حداقل ۱۰ نویسه باشد') }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="role" label={L('Role', 'نقش')} initialValue="operator">
            <Select options={roleOptions} />
          </Form.Item>
        </Space>
        <Button type="primary" htmlType="submit" loading={adminAct.isPending} disabled={adminAct.isPending}>
          {L('Add admin', 'افزودن مدیر')}
        </Button>
      </Form>
      <ReauthModal
        open={!!reauthFor}
        danger={reauthFor?.danger}
        title={reauthFor?.title ?? ''}
        body={L(
          'Managing staff accounts needs your current password (and the two-factor code when it is on).',
          'برای مدیریت حساب‌های مدیران، رمز فعلی‌تان لازم است (و کد دومرحله‌ای اگر فعال باشد).',
        )}
        okText={L('Confirm', 'تأیید')}
        onCancel={() => setReauthFor(null)}
        onSubmit={async (r) => {
          if (!reauthFor) return
          await adminAct.mutateAsync(() => reauthFor.run(r))
          setReauthFor(null)
        }}
      />
    </Card>
  )
}

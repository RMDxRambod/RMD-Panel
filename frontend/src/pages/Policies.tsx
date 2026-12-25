import { DeleteOutlined, PlusOutlined, SearchOutlined, ThunderboltOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App as AntApp, Button, Card, Col, Empty, Flex, Input, List, Popconfirm, Row, Space, Switch, Tabs, Tag, Typography } from 'antd'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../api/client'
import { useRole } from '../lib/panel'
import { GROUPS, KNOWN, NON_GAMING_KEYS, PROFILES, type GroupId } from './policyMeta'

type Rules = Record<string, boolean | string[] | Record<string, string>>
interface ConfigResponse {
  rules: Rules
}
interface CatalogEntry {
  key: string
  label: string
  blocking?: boolean
  locked?: boolean
}
interface PoliciesResponse {
  catalog?: CatalogEntry[]
}
type ListKey = 'custom_blocked' | 'custom_direct' // custom_proxied/custom_records are managed elsewhere

const CONFIG_KEY = ['policies-config']

// ---- validation: mirrors validPolicyDomain / net.ParseIP in internal/web/server.go ----
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const normalizeDomain = (raw: string) => raw.trim().toLowerCase().replace(/\.$/, '')
function validDomain(raw: string, wildcard: boolean): boolean {
  let d = normalizeDomain(raw)
  if (wildcard && d.startsWith('*.')) d = d.slice(2)
  return d.length > 0 && d.length <= 253 && d.includes('.') && d.split('.').every((l) => LABEL.test(l))
}
// shortcut: IPv6 is checked by shape only (hex, colons, dots); the server does the exact parse.

const asList = (v: Rules[string] | undefined): string[] => (Array.isArray(v) ? v : [])

function useRulesMutation() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { message } = AntApp.useApp()
  return useMutation({
    mutationFn: (patch: Rules) => post<{ success: boolean }>('/api/config/rules', patch),
    onMutate: async (patch) => {
      await qc.cancelQueries({ queryKey: CONFIG_KEY })
      const prev = qc.getQueryData<ConfigResponse>(CONFIG_KEY)
      if (prev) qc.setQueryData<ConfigResponse>(CONFIG_KEY, { ...prev, rules: { ...prev.rules, ...patch } })
      return { prev }
    },
    onError: (e: Error, patch, ctx) => {
      // Roll back only this patch's keys, and only where the cache
      // still holds our optimistic value: a concurrent save that
      // landed meanwhile must not be reverted by our failure.
      if (ctx?.prev) {
        const cur = qc.getQueryData<ConfigResponse>(CONFIG_KEY)
        if (cur) {
          const rules = { ...cur.rules }
          for (const k of Object.keys(patch)) {
            if (JSON.stringify(rules[k]) === JSON.stringify(patch[k])) {
              if (k in ctx.prev.rules) rules[k] = ctx.prev.rules[k]
              else delete rules[k]
            }
          }
          qc.setQueryData<ConfigResponse>(CONFIG_KEY, { ...cur, rules })
        }
      }
      void message.error(`${t('policies.saveFailed')}: ${e.message}`)
    },
    onSettled: () => void qc.invalidateQueries({ queryKey: CONFIG_KEY }),
  })
}

// ---------------------------------------------------------------- custom rule editors

function DomainListEditor({ listKey, wildcard, rules, hint, needle = '' }: { listKey: ListKey; wildcard: boolean; rules: Rules; hint: string; needle?: string }) {
  const { readOnly } = useRole()
  const { t } = useTranslation()
  const save = useRulesMutation()
  const [text, setText] = useState('')
  const [error, setError] = useState('')
  const items = asList(rules[listKey])
  const shownItems = needle ? items.filter((d) => d.toLowerCase().includes(needle)) : items

  const add = () => {
    if (save.isPending || readOnly) return
    const parts = text.split(/[\s,]+/).filter(Boolean)
    if (!parts.length) return
    for (const p of parts) {
      if (p.includes('*') && !wildcard) return setError(t('policies.custom.invalidWildcard', { v: p }))
      if (!validDomain(p, wildcard)) return setError(t('policies.custom.invalidDomain', { v: p }))
    }
    const next = [...new Set([...items, ...parts.map(normalizeDomain)])]
    if (next.length === items.length) return setError(t('policies.custom.duplicate'))
    const submitted = text
    // Clear the input only after the save succeeds (and only if the
    // admin has not typed something new in the meantime).
    save.mutate(
      { [listKey]: next },
      {
        onSuccess: () => {
          setText((cur) => (cur === submitted ? '' : cur))
          setError('')
        },
      },
    )
  }

  return (
    <Space orientation="vertical" style={{ width: '100%' }} size="small">
      <Typography.Text type="secondary">{hint}</Typography.Text>
      <Space.Compact style={{ width: '100%' }}>
        <Input
          disabled={readOnly || save.isPending}
          value={text}
          status={error ? 'error' : undefined}
          placeholder={t('policies.custom.domainPlaceholder')}
          aria-label={t('policies.custom.domain')}
          dir="ltr"
          onChange={(e) => {
            setText(e.target.value)
            setError('')
          }}
          onPressEnter={add}
        />
        <Button type="primary" icon={<PlusOutlined />} onClick={add} loading={save.isPending} disabled={readOnly || save.isPending}>
          {t('policies.custom.add')}
        </Button>
      </Space.Compact>
      {error ? <Typography.Text type="danger">{error}</Typography.Text> : <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('policies.custom.multiHint')}</Typography.Text>}
      <List
        size="small"
        bordered
        dataSource={shownItems}
        locale={{ emptyText: needle ? t('policies.noMatch', { q: needle }) : t('policies.custom.empty') }}
        style={{ maxHeight: 280, overflowY: 'auto' }}
        renderItem={(d) => (
          <List.Item
            actions={[<Popconfirm key="rm" title={`${t('policies.custom.remove')}: ${d}`} okText={t('policies.custom.remove')} okButtonProps={{ danger: true, loading: save.isPending, disabled: save.isPending }} cancelText={t('common.cancel')} onConfirm={() => { if (!save.isPending) save.mutate({ [listKey]: items.filter((x) => x !== d) }) }}><Button type="text" danger size="small" loading={save.isPending} disabled={readOnly || save.isPending} icon={<DeleteOutlined />} aria-label={`${t('policies.custom.remove')}: ${d}`} /></Popconfirm>]}
          >
            <Typography.Text code dir="ltr">{d}</Typography.Text>
          </List.Item>
        )}
      />
    </Space>
  )
}

// ---------------------------------------------------------------- preset cards

interface PresetView {
  key: string
  name: string
  desc: string
  tags: string
  blocking: boolean
  locked: boolean
}

function PresetCard({ p, on, busy, catalogReady, onToggle }: { p: PresetView; on: boolean; busy: boolean; catalogReady: boolean; onToggle: (next: boolean) => void }) {
  const { readOnly } = useRole()
  const { t } = useTranslation()
  return (
    <Card size="small" style={{ height: '100%' }} styles={{ body: { display: 'flex', flexDirection: 'column', gap: 6 } }}>
      <Flex justify="space-between" align="flex-start" gap={12}>
        <div style={{ minWidth: 0 }}>
          <Typography.Text strong>{p.name}</Typography.Text>
          {p.blocking && <Tag color="red" style={{ marginInlineStart: 8 }}>{t('policies.blocking')}</Tag>}
          {p.locked && <Tag style={{ marginInlineStart: 8 }}>{t('policies.locked')}</Tag>}
          {p.tags && (
            <div>
              <Typography.Text type="secondary" style={{ fontSize: 12 }} dir="ltr">{p.tags}</Typography.Text>
            </div>
          )}
        </div>
        {/* A server-locked category (or one whose lock state is not
            known yet because the catalog has not loaded) never gets
            a live switch: the backend refuses to enable it, so an
            enabled-looking toggle would be a false promise. */}
        <Switch checked={on && !p.locked} loading={busy} disabled={readOnly || busy || p.locked || !catalogReady} onChange={onToggle} aria-label={p.locked ? `${p.name} (${t('policies.locked')})` : p.name} />
      </Flex>
      <Typography.Text type="secondary" style={{ fontSize: 13 }}>{p.desc}</Typography.Text>
      {p.locked && <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('policies.lockedHint')}</Typography.Text>}
    </Card>
  )
}

export default function Policies() {
  const { readOnly } = useRole()
  const { t, i18n } = useTranslation()
  const { message } = AntApp.useApp()
  const save = useRulesMutation()
  const [q, setQ] = useState('')
  const [tab, setTab] = useState<string>()
  const [pending, setPending] = useState<Set<string>>(new Set())

  const cfg = useQuery({ queryKey: CONFIG_KEY, queryFn: () => request<ConfigResponse>('/api/config') })
  const cat = useQuery({ queryKey: ['policies-catalog'], queryFn: () => request<PoliciesResponse>('/api/policies'), staleTime: 60_000 })
  const rules = cfg.data?.rules

  const groups = useMemo(() => {
    const catalog = new Map((cat.data?.catalog ?? []).map((c) => [c.key, c]))
    const view = (id: string, tags: string): PresetView => {
      const key = `enable_${id}`
      return {
        key, name: t(`policies.preset.${id}.name`), desc: t(`policies.preset.${id}.desc`), tags,
        blocking: catalog.get(key)?.blocking === true,
        // The synced server definition decides the lock, also for
        // presets this panel has copy for — not only for extras.
        locked: catalog.get(key)?.locked === true,
      }
    }
    const out: { id: GroupId | 'other'; items: PresetView[] }[] = GROUPS.map((g) => ({ id: g.id, items: g.presets.map((p) => view(p.id, p.tags)) }))
    // Keys the server knows that this panel has no copy for: show them
    // rather than hide a live switch — except non-gaming categories,
    // which are never shown at all.
    const extra = Object.keys(rules ?? {})
      .filter((k) => k.startsWith('enable_') && !KNOWN.has(k) && !NON_GAMING_KEYS.has(k) && catalog.get(k)?.locked !== true)
      .map((k) => ({ key: k, name: catalog.get(k)?.label ?? k, desc: '', tags: '', blocking: catalog.get(k)?.blocking === true, locked: false }))
    if (extra.length) out.push({ id: 'other', items: extra })
    return out
    // i18n.language re-translates the memoised strings on language switch.
  }, [cat.data, rules, t, i18n.language])

  if (cfg.isError && !rules) {
    return <Alert type="error" showIcon title={t('policies.loadFailed')} description={cfg.error.message} action={<Button size="small" onClick={() => void cfg.refetch()}>{t('common.retry')}</Button>} />
  }
  if (!rules) return <Card loading />

  const needle = q.trim().toLowerCase()
  const match = (p: PresetView) => !needle || `${p.name} ${p.tags} ${p.desc} ${p.key}`.toLowerCase().includes(needle)
  // Until the server catalog is in hand the lock state is unknown;
  // switches and profiles stay disabled rather than guess.
  const catalogReady = Array.isArray(cat.data?.catalog)
  const allItems = groups.flatMap((g) => g.items)
  const lockedKeys = new Set(allItems.filter((p) => p.locked).map((p) => p.key))
  const isOn = (k: string) => !NON_GAMING_KEYS.has(k) && !lockedKeys.has(k) && rules[k] === true
  const totalOn = allItems.filter((p) => isOn(p.key)).length
  const totalUnlocked = allItems.filter((p) => !p.locked).length

  const setKeys = (rawKeys: string[], value: boolean, done?: (applied: number, skipped: number) => void) => {
    const keys = rawKeys.filter((k) => !NON_GAMING_KEYS.has(k) && !lockedKeys.has(k))
    const skipped = rawKeys.length - keys.length
    if (!catalogReady || !keys.length) {
      done?.(0, rawKeys.length)
      return
    }
    setPending((s) => new Set([...s, ...keys]))
    save.mutate(Object.fromEntries(keys.map((k) => [k, value])), {
      onSuccess: () => done?.(keys.length, skipped),
      onSettled: () => setPending((s) => new Set([...s].filter((k) => !keys.includes(k)))),
    })
  }
  const toggle = (key: string, next: boolean) => setKeys([key], next)

  const visible = groups.map((g) => ({ ...g, shown: g.items.filter(match) })).filter((g) => g.shown.length > 0)

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <Flex justify="space-between" align="flex-end" gap={12} wrap>
        <div>
          <Typography.Title level={1} style={{ margin: 0 }}>{t('policies.title')}</Typography.Title>
          <Typography.Text type="secondary">{t('policies.subtitle')}</Typography.Text>
        </div>
        <Input type="search" allowClear prefix={<SearchOutlined />} placeholder={t('policies.search')} aria-label={t('policies.search')} value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 320, width: '100%' }} />
      </Flex>

      {!catalogReady && (
        <Alert
          type="warning"
          showIcon
          title={t('policies.catalogUnknown')}
          action={cat.isError ? <Button size="small" onClick={() => void cat.refetch()}>{t('common.retry')}</Button> : undefined}
        />
      )}

      <Card size="small" title={<Space><ThunderboltOutlined />{t('policies.profiles')}</Space>} extra={<Tag>{t('policies.enabledOf', { on: totalOn, total: totalUnlocked })}</Tag>}>
        <Typography.Paragraph type="secondary" style={{ marginBottom: 12 }}>{t('policies.profilesHint')}</Typography.Paragraph>
        <Row gutter={[12, 12]}>
          {PROFILES.map((pr) => {
            const name = t(`policies.profile.${pr.id}.name`)
            const allLocked = pr.keys.every((k) => lockedKeys.has(k) || NON_GAMING_KEYS.has(k))
            return (
              <Col key={pr.id} xs={12} md={6}>
                <Button
                  block
                  disabled={readOnly || !catalogReady || allLocked || pr.keys.some((k) => pending.has(k))}
                  style={{ height: 'auto', padding: '8px 12px', textAlign: 'start' }}
                  loading={pr.keys.some((k) => pending.has(k))}
                  onClick={() =>
                    setKeys(pr.keys, true, (applied, skipped) => {
                      if (!applied) void message.warning(t('policies.profileNoneApplied', { name }))
                      else if (skipped) void message.warning(t('policies.profileAppliedSkipped', { name, skipped }))
                      else void message.success(t('policies.profileApplied', { name }))
                    })
                  }
                >
                  <div style={{ fontWeight: 600 }}>{name}</div>
                  <div style={{ fontSize: 12, opacity: 0.65, whiteSpace: 'normal' }}>{t(`policies.profile.${pr.id}.desc`)}</div>
                </Button>
              </Col>
            )
          })}
        </Row>
      </Card>

      {visible.length === 0 &&
        !asList(rules.custom_blocked).some((d) => d.toLowerCase().includes(needle)) &&
        !asList(rules.custom_direct).some((d) => d.toLowerCase().includes(needle)) && (
          <Empty description={t('policies.noMatch', { q: q.trim() })} />
        )}

      <Tabs
        activeKey={tab === 'custom' || visible.some((g) => g.id === tab) ? tab : (visible[0]?.id ?? 'custom')}
        onChange={setTab}
        items={[
          ...visible.map((g) => ({
            key: g.id,
            label: `${t(`policies.group.${g.id}.title`)} (${g.shown.filter((p) => isOn(p.key)).length}/${(needle ? g.shown : g.items).filter((p) => !p.locked).length})`,
            children: (
              <>
                <Typography.Paragraph type="secondary">{t(`policies.group.${g.id}.desc`)}</Typography.Paragraph>
                <Row gutter={[12, 12]}>
                  {g.shown.map((p) => (
                    <Col key={p.key} xs={24} md={12} xl={8} xxl={6}>
                      <PresetCard p={p} on={isOn(p.key)} busy={pending.has(p.key)} catalogReady={catalogReady} onToggle={(n) => toggle(p.key, n)} />
                    </Col>
                  ))}
                </Row>
              </>
            ),
          })),
          {
            key: 'custom',
            label: t('policies.custom.title'),
            children: (
              <>
        <Typography.Paragraph type="secondary">{t('policies.custom.subtitle')}</Typography.Paragraph>
        <Tabs
          items={[
            { key: 'blocked', label: `${t('policies.custom.blocked')} (${asList(rules.custom_blocked).length})`, children: <DomainListEditor listKey="custom_blocked" wildcard rules={rules} needle={needle} hint={t('policies.custom.blockedHint')} /> },
            { key: 'direct', label: `${t('policies.custom.direct')} (${asList(rules.custom_direct).length})`, children: <DomainListEditor listKey="custom_direct" wildcard rules={rules} needle={needle} hint={t('policies.custom.directHint')} /> },
          ]}
        />
      </>
            ),
          },
        ]}
      />
    </Space>
  )
}

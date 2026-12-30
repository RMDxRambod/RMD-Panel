import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { request } from '../api/client'
import type { Me, PanelBrand, PanelConfig, SalesBotStatus } from '../api/types'
import { fetchWithTimeout, ME_REQUEST_TIMEOUT_MS, roleGateState } from './roleGate'

// One shared read of /api/config; every settings section edits against it and
// invalidates ['config'] after a save.
export const useConfig = () =>
  useQuery({ queryKey: ['config'], queryFn: () => request<PanelConfig>('/api/config'), staleTime: 5_000 })

// Clipboard API needs a secure context; the panel is often served over plain
// http on a raw IP, so fall back to a hidden textarea.
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    // The fallback textarea steals focus (and any text selection);
    // removing it used to drop focus to <body>. Restore both.
    const prev = document.activeElement as HTMLElement | null
    const sel =
      prev instanceof HTMLInputElement || prev instanceof HTMLTextAreaElement
        ? { start: prev.selectionStart, end: prev.selectionEnd }
        : null
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    try {
      return document.execCommand('copy')
    } finally {
      ta.remove()
      if (prev && prev !== document.body && document.contains(prev)) {
        prev.focus({ preventScroll: true })
        if (sel && sel.start !== null && (prev instanceof HTMLInputElement || prev instanceof HTMLTextAreaElement)) {
          try {
            prev.setSelectionRange(sel.start, sel.end)
          } catch {
            /* some input types have no selection */
          }
        }
      }
    }
  }
}

export const errText = (e: unknown, fallback: string) => (e instanceof Error && e.message ? e.message : fallback)

export const usePanelBrand = () =>
  useQuery({ queryKey: ['panel-brand'], queryFn: () => request<PanelBrand>('/api/settings/panel'), staleTime: 5_000 })
// Role/session probe. Hard timeout and no automatic retry (round
// 58): a hung or failing /api/auth/me must settle into the definite
// error state AdminRoute renders (retry / sign in again), never
// leave role-gated pages on an eternal loading card. A manual retry
// goes through refetch (useRole.refetchRole).
export const useMe = () =>
  useQuery({
    queryKey: ['me'],
    queryFn: () =>
      fetchWithTimeout((signal) => request<Me>('/api/auth/me', { signal }), ME_REQUEST_TIMEOUT_MS),
    staleTime: 30_000,
    retry: false,
  })
// Shared read of the sales-bot settings/status (dashboard card, bot tab,
// advanced API guide). Admin-only endpoint: pass enabled=false for other roles.
export const useSalesBot = (enabled = true) =>
  useQuery({
    queryKey: ['sales-bot'],
    queryFn: () => request<SalesBotStatus>('/api/settings/bot'),
    staleTime: 5_000,
    retry: false,
    enabled,
  })
// Gaming-only: legacy social/combined values display as gaming.
export const profileLabel = (_plan: string | undefined, fa: boolean) => (fa ? 'گیمینگ' : 'Gaming')
export const gamingOnlyPlans = (_plans: string[] | undefined) => ['gaming']

// Role helpers (me.role) — the matrix the Go backend actually
// enforces (admins.go roleAllowed/secretReadPath, requireAdminOnly
// routes, node-master and public-api role gates): admin everything;
// viewer reads overview/clients/policies/logs/guide only — servers,
// resellers, sales, themes, API and settings answer 403 for a
// viewer (node topology, admin-only resources, secret-bearing
// settings), so their links/pages stay hidden instead of opening
// dead screens; operator additionally reads servers and mutates
// only subscribers + policies (+ cache flush), with resellers/
// sales/themes/API/settings likewise admin-only. Until
// /api/auth/me loads the role is unknown, so mutation controls
// stay hidden/disabled rather than flashing enabled.
export type PanelPage =
  | 'overview' | 'clients' | 'servers' | 'resellers' | 'policies'
  | 'logs' | 'guide' | 'sales' | 'themes' | 'api' | 'settings'

// Pages a viewer session cannot open at all (backend 403 on GET).
const VIEWER_CLOSED: PanelPage[] = ['servers', 'resellers', 'sales', 'themes', 'api', 'settings']
// Pages an operator session cannot open at all (backend 403 on
// GET, plus logs which stays admin/viewer like the host panel).
const OPERATOR_CLOSED: PanelPage[] = ['resellers', 'sales', 'themes', 'settings', 'logs', 'api']
// Pages only an admin may mutate; viewer/operator read them with
// disabled forms, exactly like the host panel's fieldset wrap.
const ADMIN_MUTATE: PanelPage[] = ['servers', 'resellers', 'sales', 'themes', 'api', 'settings']

export const roleCanView = (role: string | undefined, page: PanelPage): boolean => {
  if (role === 'admin') return true
  if (role === 'viewer') return !VIEWER_CLOSED.includes(page)
  if (role === 'operator') return !OPERATOR_CLOSED.includes(page)
  return false
}
export const roleCanMutatePage = (role: string | undefined, page: PanelPage): boolean => {
  if (role === 'admin') return true
  if (role === 'operator') return !ADMIN_MUTATE.includes(page)
  return false
}

export const useRole = () => {
  const { data: me, isLoading, isFetching, error, refetch } = useMe()
  const role = me?.role
  return {
    me,
    role,
    roleLoaded: !!me,
    roleLoading: isLoading,
    roleFetching: isFetching,
    roleError: error,
    // 'loading' only while the first /api/auth/me attempt is in
    // flight; 'error' is the definite retry/sign-in state.
    roleGate: roleGateState({ loaded: !!me, error }),
    refetchRole: refetch,
    isAdmin: role === 'admin',
    isViewer: role === 'viewer',
    isOperator: role === 'operator',
    canMutate: role === 'admin' || role === 'operator',
    readOnly: role !== 'admin' && role !== 'operator',
    canView: (page: PanelPage) => roleCanView(role, page),
    canMutatePage: (page: PanelPage) => roleCanMutatePage(role, page),
  }
}

// Seed form fields from stored config without wiping typing on refetch:
// a field is (re)seeded only the first time it is seen or when its own
// stored value actually changed since the last seed.
export function useSeedOnStoredChange(
  stored: Record<string, unknown>,
  apply: (key: string, value: never) => void,
  // Current local value per key: when it differs from the last seed the
  // admin has unsaved typing there, and a stored change (another save,
  // another tab) must not wipe it. The baseline still advances so the
  // next stored change is compared against the newest stored value.
  current?: (key: string) => unknown,
) {
  const seeded = useRef<Record<string, unknown>>({})
  const applyRef = useRef(apply)
  applyRef.current = apply
  const currentRef = useRef(current)
  currentRef.current = current
  const snapshot = JSON.stringify(stored)
  useEffect(() => {
    const values = JSON.parse(snapshot) as Record<string, unknown>
    for (const [key, value] of Object.entries(values)) {
      if (!(key in seeded.current) || seeded.current[key] !== value) {
        const dirty = key in seeded.current && currentRef.current !== undefined && currentRef.current(key) !== seeded.current[key]
        seeded.current[key] = value
        if (!dirty) applyRef.current(key, value as never)
      }
    }
  }, [snapshot])
}

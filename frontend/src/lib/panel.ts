import { useQuery } from '@tanstack/react-query'
import { request } from '../api/client'
import type { Me, PanelBrand, PanelConfig, SalesBotStatus } from '../api/types'

// One shared read of /api/config; every settings section edits against it and
// invalidates ['config'] after a save.
export const useConfig = () =>
  useQuery({ queryKey: ['config'], queryFn: () => request<PanelConfig>('/api/config'), staleTime: 5_000 })

// Clipboard API needs a secure context; the panel is often served over plain
// http on a raw IP, so fall back to a hidden textarea.
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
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
    }
  }
}

export const errText = (e: unknown, fallback: string) => (e instanceof Error && e.message ? e.message : fallback)

export const usePanelBrand = () =>
  useQuery({ queryKey: ['panel-brand'], queryFn: () => request<PanelBrand>('/api/settings/panel'), staleTime: 5_000 })
export const useMe = () =>
  useQuery({ queryKey: ['me'], queryFn: () => request<Me>('/api/auth/me'), staleTime: 30_000 })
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

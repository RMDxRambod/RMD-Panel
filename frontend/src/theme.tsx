import { theme as antTheme, type ThemeConfig } from 'antd'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import type { PanelBrand } from './api/types'
import i18n from './i18n'

export type Mode = 'light' | 'dark' | 'ultra'
const KEY = 'wpdns_ui_theme'
export const DEFAULT_NEON = '#22d3ee' // turquoise


// WCAG contrast helpers: primary-button text and link colour are
// derived from the neon luminance, never assumed white (white on
// the default turquoise measured ~1.81:1).
export function hexRgb(hex: string): [number, number, number] | null {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex.trim())
  if (!m) return null
  const n = parseInt(m[1], 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}
export function luminance(hex: string): number {
  const rgb = hexRgb(hex)
  if (!rgb) return 0
  const lin = rgb.map((v) => {
    const c = v / 255
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)
  })
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
}
export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}
export function onAccentText(accent: string): string {
  return contrastRatio(accent, '#041016') >= contrastRatio(accent, '#ffffff') ? '#041016' : '#ffffff'
}
function mixHex(hex: string, target: string, amt: number): string {
  const a = hexRgb(hex); const b = hexRgb(target)
  if (!a || !b) return hex
  const c = a.map((v, i) => Math.round(v + (b[i] - v) * amt))
  return '#' + c.map((v) => v.toString(16).padStart(2, '0')).join('')
}
// Link colour that reaches 4.5:1 on the mode background: darken on
// light, lighten on dark, in small steps from the chosen neon.
export function linkColorFor(mode: Mode, neon: string): string {
  const bg = mode === 'light' ? '#ffffff' : mode === 'ultra' ? '#000000' : '#0b0d10'
  let color = neon
  for (let i = 0; i < 20 && contrastRatio(color, bg) < 4.5; i++) {
    color = mixHex(color, mode === 'light' ? '#000000' : '#ffffff', 0.12)
  }
  return color
}

const brand = (neon: string, mode: Mode = 'dark') => ({
  colorPrimary: neon,
  colorLink: linkColorFor(mode, neon),
  colorTextLightSolid: onAccentText(neon),
  borderRadius: 10,
  controlHeight: 36,
  fontSize: 14,
  fontFamily: "'Vazirmatn', Tahoma, 'Segoe UI', 'Noto Naskh Arabic', system-ui, -apple-system, sans-serif",
})

// Quiet black-neon, clean: flat near-black surfaces, hairline
// borders, and the neon kept for the primary action / selected item only —
// no glowing blocks. Three themes: light, dark (default), and an "ultra
// dark" that drops the surfaces to near black for OLED screens. The accent
// is the panel customer's neon (turquoise by default).
export function themeFor(mode: Mode, neon: string = DEFAULT_NEON): ThemeConfig {
  if (mode === 'light') {
    return {
      token: brand(neon, mode),
      algorithm: antTheme.defaultAlgorithm,
      components: {
        Layout: { siderBg: '#ffffff', headerBg: '#ffffff', bodyBg: '#f6f7f9' },
        Menu: { itemSelectedBg: `${linkColorFor(mode, neon)}1a`, itemSelectedColor: linkColorFor(mode, neon) },
        Table: { headerColor: '#6b7280', rowHoverBg: 'rgba(15,23,42,0.03)', borderColor: 'rgba(15,23,42,0.07)' },
        Card: { colorBorderSecondary: 'rgba(15,23,42,0.08)' },
      },
    }
  }
  if (mode === 'dark') {
    return {
      token: {
        ...brand(neon, mode),
        colorBgBase: '#0b0d10',
        colorBgContainer: '#12151a',
        colorBgElevated: '#171b21',
        colorBgLayout: '#0b0d10',
        colorBorder: 'rgba(148,163,184,0.16)',
        colorBorderSecondary: 'rgba(148,163,184,0.10)',
        colorTextSecondary: 'rgba(226,232,240,0.62)',
        colorTextTertiary: 'rgba(226,232,240,0.45)',
      },
      algorithm: antTheme.darkAlgorithm,
      components: {
        Layout: { siderBg: '#0e1013', headerBg: '#0e1013', bodyBg: '#0b0d10' },
        Menu: { darkItemBg: 'transparent', darkItemSelectedBg: `${neon}1f`, darkItemSelectedColor: linkColorFor(mode, neon), darkItemColor: 'rgba(226,232,240,0.78)', darkItemHoverBg: 'rgba(148,163,184,0.08)' },
        Table: { headerColor: 'rgba(226,232,240,0.5)', rowHoverBg: 'rgba(148,163,184,0.05)', borderColor: 'rgba(148,163,184,0.09)' },
        Card: { colorBorderSecondary: 'rgba(148,163,184,0.12)' },
      },
    }
  }
  return {
    algorithm: antTheme.darkAlgorithm,
    token: {
      ...brand(neon, mode),
      colorBgBase: '#000',
      colorBgContainer: '#0a0a0b',
      colorBgElevated: '#101012',
      colorBgLayout: '#000',
      colorBorder: 'rgba(148,163,184,0.16)',
      colorBorderSecondary: 'rgba(148,163,184,0.10)',
      colorTextSecondary: 'rgba(226,232,240,0.62)',
    },
    components: {
      Layout: { siderBg: '#050505', headerBg: '#050505', bodyBg: '#000' },
      Menu: { darkItemBg: 'transparent', darkItemSelectedBg: `${neon}1f`, darkItemSelectedColor: linkColorFor(mode, neon), darkItemColor: 'rgba(226,232,240,0.78)', darkItemHoverBg: 'rgba(148,163,184,0.08)' },
      Table: { headerColor: 'rgba(226,232,240,0.5)', rowHoverBg: 'rgba(148,163,184,0.05)', borderColor: 'rgba(148,163,184,0.09)' },
      Card: { colorBorderSecondary: 'rgba(148,163,184,0.12)' },
    },
  }
}

interface Ctx {
  mode: Mode
  setMode: (m: Mode) => void
  neon: string
  slogan: string
  applyBrand: (b: PanelBrand) => void
}
const ThemeCtx = createContext<Ctx>({ mode: 'dark', setMode: () => {}, neon: DEFAULT_NEON, slogan: '', applyBrand: () => {} })
export const useMode = () => useContext(ThemeCtx)

export function ThemeModeProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<Mode>(() => {
    try {
      const v = localStorage.getItem(KEY)
      if (v === 'light' || v === 'dark' || v === 'ultra') return v
    } catch {
      /* storage blocked */
    }
    return 'dark' // RMD PANEL is black-neon by default; light is opt-in.
  })
  const [neon, setNeon] = useState(DEFAULT_NEON)
  const [slogan, setSlogan] = useState('')

  const applyBrand = useCallback((b: PanelBrand) => {
    if (b.neon_color) setNeon(b.neon_color)
    setSlogan(b.slogan ?? '')
    // Panel language is persistent server-side; Persian is the default
    // (same as the host panel), English applies when the customer saved it.
    const lang = b.language === 'en' ? 'en' : 'fa'
    // An explicit local choice (header switcher / login page) is the
    // operator's own preference for this browser: the server-saved
    // panel language must not silently revert it on every load.
    let local: string | null = null
    try {
      local = localStorage.getItem('wpdns_ui_lang')
    } catch {
      /* storage blocked */
    }
    if (local === 'en' || local === 'fa') {
      if (i18n.language !== local) void i18n.changeLanguage(local)
      return
    }
    if (i18n.language !== lang) void i18n.changeLanguage(lang)
    try {
      localStorage.setItem('wpdns_ui_lang', lang)
    } catch {
      /* storage blocked */
    }
  }, [])

  // Public branding (no session needed): neon, slogan, language.
  useEffect(() => {
    let alive = true
    fetch('/brand/panel.json')
      .then((r) => (r.ok ? r.json() : null))
      .then((b: PanelBrand | null) => {
        if (alive && b) applyBrand(b)
      })
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [applyBrand])

  useEffect(() => {
    try {
      localStorage.setItem(KEY, mode)
    } catch {
      /* storage blocked */
    }
    document.documentElement.dataset.theme = mode
    // Native controls (datetime-local picker, scrollbars) follow the
    // panel theme instead of the OS one.
    document.documentElement.style.colorScheme = mode === 'light' ? 'light' : 'dark'
    document.documentElement.style.setProperty('--neon', neon)
    // Text ON the neon (skip-link, active chips) and neon AS text
    // (focus rings) both follow the custom colour's luminance.
    document.documentElement.style.setProperty('--on-neon', onAccentText(neon))
    document.documentElement.style.setProperty('--neon-text', linkColorFor(mode, neon))
    document.body.style.background = mode === 'light' ? '#f5f5f5' : mode === 'ultra' ? '#000' : '#141414'
  }, [mode, neon])
  const value = useMemo(() => ({ mode, setMode, neon, slogan, applyBrand }), [mode, neon, slogan, applyBrand])
  return <ThemeCtx.Provider value={value}>{children}</ThemeCtx.Provider>
}

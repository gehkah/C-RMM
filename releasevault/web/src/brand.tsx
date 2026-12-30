import React, { useEffect, useState } from 'react'
import { Moon, Sun } from 'lucide-react'
import { withBase } from './api'
import { LANG, tr, toggleLang } from './i18n'

// The server writes the name from RMM_BRAND_NAME into index.html
const configured = document.querySelector<HTMLMetaElement>('meta[name="rv-brand"]')?.content || ''
export const BRAND = configured && !configured.startsWith('__') ? configured : "C'RMM"
export const APP_NAME = `${BRAND} Vault`

const OWN_LOGO = withBase('/logo.svg')

// C'RMM serves its logo at the root of the domain, so a replaced logo shows up here too
export function Logo({ className }: { className?: string }) {
  const [src, setSrc] = useState('/logo.svg')
  return <img src={src} alt="" className={className} onError={() => src !== OWN_LOGO && setSrc(OWN_LOGO)} />
}

export function initFavicon() {
  const img = new Image()
  img.onload = () => document.querySelector('link[rel="icon"]')?.setAttribute('href', '/logo.svg')
  img.src = '/logo.svg'
}

// Light / dark: same setting (crmm_theme) and same rules as the C'RMM dashboard, see index.html for the first paint
type Theme = 'light' | 'dark'
const systemLight = window.matchMedia('(prefers-color-scheme: light)')
const systemTheme = (): Theme => (systemLight.matches ? 'light' : 'dark')

function savedTheme(): Theme | null {
  try {
    const t = localStorage.getItem('crmm_theme')
    return t === 'light' || t === 'dark' ? t : null
  } catch {
    return null
  }
}

export function ThemeButton({ className }: { className?: string }) {
  const [theme, setTheme] = useState<Theme>(savedTheme() || systemTheme())

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  useEffect(() => {
    // Changed in the dashboard (other tab) or on the device
    const sync = () => setTheme(savedTheme() || systemTheme())
    window.addEventListener('storage', sync)
    systemLight.addEventListener('change', sync)
    return () => {
      window.removeEventListener('storage', sync)
      systemLight.removeEventListener('change', sync)
    }
  }, [])

  const toggle = () => {
    const next: Theme = theme === 'light' ? 'dark' : 'light'
    try {
      if (next === systemTheme()) localStorage.removeItem('crmm_theme')
      else localStorage.setItem('crmm_theme', next)
    } catch {
      // Without storage the choice lasts until the page is closed
    }
    setTheme(next)
  }

  const label = theme === 'light' ? tr('Auf dunkles Theme umschalten') : tr('Auf helles Theme umschalten')
  const Icon = theme === 'light' ? Moon : Sun
  return (
    <button type="button" onClick={toggle} title={label} aria-label={label} className={className}>
      <Icon className="h-4 w-4" />
    </button>
  )
}

export function LanguageButton({ className }: { className?: string }) {
  const label = LANG === 'en' ? 'Auf Deutsch umschalten' : 'Switch to English'
  return (
    <button type="button" onClick={toggleLang} title={label} aria-label={label} className={className}>
      {LANG === 'en' ? 'DE' : 'EN'}
    </button>
  )
}

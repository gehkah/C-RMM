import { ui, messages as list } from './en'

// Same setting (rmm_ui_lang) and same default as the C'RMM dashboard
const KEY = 'rmm_ui_lang'
export type Lang = 'de' | 'en'

function savedLang(): Lang {
  try {
    return localStorage.getItem(KEY) === 'de' ? 'de' : 'en'
  } catch {
    return 'en'
  }
}

export const LANG: Lang = savedLang()
document.documentElement.lang = LANG

export function toggleLang() {
  try {
    localStorage.setItem(KEY, LANG === 'de' ? 'en' : 'de')
  } catch {
    // Without storage the language cannot be kept
  }
  window.location.reload()
}

const fill = (text: string, values: unknown[]) => text.replace(/\{(\d+)\}/g, (_, i) => String(values[Number(i)]))

/** Translates a text of the interface: tr('Text') or tr`Text with ${value}` */
export function tr(text: string | TemplateStringsArray, ...values: unknown[]): string {
  const key = typeof text === 'string' ? text : text.reduce((all, part, i) => `${all}{${i - 1}}${part}`)
  const translated = LANG === 'en' ? ui[key] ?? key : key
  return typeof text === 'string' ? translated : fill(translated, values)
}

/** Address of a download that exists in both languages */
export const withLang = (url: string) => `${url}?lang=${LANG}`

const messages: Record<string, string> = list

// Longer texts first, so that a general pattern does not win over a specific one
const patterns = Object.keys(messages)
  .filter((k) => /\{\d+\}|[ (]$/.test(k))
  .sort((a, b) => b.replace(/\{\d+\}/g, '').length - a.replace(/\{\d+\}/g, '').length)
  .map((k) => {
    const order: number[] = []
    const source = k
      .split(/(\{\d+\})/)
      .map((part) => {
        const m = part.match(/^\{(\d+)\}$/)
        if (!m) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        order.push(Number(m[1]))
        return '([^]*?)'
      })
      .join('')
    return { key: k, order, re: new RegExp(`^${source}${/[ (]$/.test(k) ? '([^]*)' : ''}$`) }
  })

/** Translates a message of the server or an agent. Unknown messages stay as they are. */
export function tMsg(text: string | undefined, depth = 0): string {
  if (!text || LANG === 'de' || depth > 4) return text || ''
  // "[12:00:00] [INFO] message"
  const prefix = text.match(/^(\[[^\]]*\]\s*)+/)?.[0] || ''
  const body = text.slice(prefix.length)
  if (messages[body]) return prefix + messages[body]
  for (const { key, order, re } of patterns) {
    const m = body.match(re)
    if (!m) continue
    const values: string[] = []
    order.forEach((n, i) => (values[n] = tMsg(m[i + 1], depth + 1)))
    const rest = m.length > order.length + 1 ? tMsg(m[order.length + 1], depth + 1) : ''
    return prefix + fill(messages[key], values) + rest
  }
  return text
}

import React, { useEffect, useMemo, useState } from 'react'
import {
  BookOpen,
  Download,
  Printer,
  Search,
  Check,
  Copy,
  Monitor,
  ShieldCheck,
  ChevronRight,
} from 'lucide-react'
import { withBase, apiFetch } from '../api'
import { LANG, tr, withLang } from '../i18n'

interface HandbookResponse {
  title: string
  markdown: string
  updated_at?: string
  download_url: string
}

interface Chapter {
  id: string
  title: string
  body: string
}

function slugifyHeading(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9äöüß]+/gi, '-')
    .replace(/^-+|-+$/g, '')
}

function splitChapters(markdown: string): { intro: string; chapters: Chapter[] } {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n')
  const introLines: string[] = []
  const chapters: Chapter[] = []
  let currentTitle = ''
  let currentLines: string[] = []

  for (const line of lines) {
    if (line.startsWith('# ')) {
      continue
    }
    if (line.startsWith('## ')) {
      if (currentTitle) {
        chapters.push({
          id: slugifyHeading(currentTitle),
          title: currentTitle,
          body: currentLines.join('\n').trim(),
        })
      }
      currentTitle = line.slice(3).trim()
      currentLines = []
      continue
    }
    if (!currentTitle) {
      if (line.trim() !== '---') introLines.push(line)
    } else {
      currentLines.push(line)
    }
  }

  if (currentTitle) {
    chapters.push({
      id: slugifyHeading(currentTitle),
      title: currentTitle,
      body: currentLines.join('\n').trim(),
    })
  }

  return { intro: introLines.join('\n').trim(), chapters }
}

function renderInline(text: string): React.ReactNode[] {
  const tokens = text.split(/(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))/g)
  return tokens.map((tok, idx) => {
    if (!tok) return null
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length >= 2) {
      return (
        <code
          key={idx}
          className="rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[12px] text-brand-200 ring-1 ring-slate-700/70"
        >
          {tok.slice(1, -1)}
        </code>
      )
    }
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length >= 4) {
      return (
        <strong key={idx} className="font-semibold text-white">
          {tok.slice(2, -2)}
        </strong>
      )
    }
    const linkMatch = tok.match(/^\[([^\]]+)\]\(([^)]+)\)$/)
    if (linkMatch) {
      return (
        <a
          key={idx}
          href={linkMatch[2]}
          target={linkMatch[2].startsWith('http') ? '_blank' : undefined}
          rel="noreferrer"
          className="text-brand-400 underline decoration-brand-500/50 hover:text-brand-300"
        >
          {linkMatch[1]}
        </a>
      )
    }
    return <React.Fragment key={idx}>{tok}</React.Fragment>
  })
}

function renderBlocks(
  body: string,
  copiedKey: string,
  onCopy: (key: string, val: string) => void,
  keyPrefix: string,
): React.ReactNode[] {
  const lines = body.split('\n')
  const out: React.ReactNode[] = []
  let i = 0

  while (i < lines.length) {
    const line = lines[i]
    const trimmed = line.trim()

    if (!trimmed || trimmed === '---') {
      i++
      continue
    }

    // Fenced code block
    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim()
      const codeLines: string[] = []
      i++
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i])
        i++
      }
      if (i < lines.length) i++
      const codeText = codeLines.join('\n')
      const blockKey = `${keyPrefix}-code-${i}`
      out.push(
        <div key={blockKey} className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90">
          <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/70 px-3.5 py-1.5 text-[11px] text-slate-400">
            <span className="font-mono uppercase">{lang || 'code'}</span>
            <button
              type="button"
              onClick={() => onCopy(blockKey, codeText)}
              className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              {copiedKey === blockKey ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
              <span>{copiedKey === blockKey ? tr('Kopiert') : tr('Kopieren')}</span>
            </button>
          </div>
          <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-slate-200">{codeText}</pre>
        </div>,
      )
      continue
    }

    // Subheading ###
    if (line.startsWith('### ')) {
      out.push(
        <h3 key={`${keyPrefix}-h3-${i}`} className="pt-3 text-base font-semibold text-brand-200">
          {renderInline(line.slice(4).trim())}
        </h3>,
      )
      i++
      continue
    }

    // Subheading ####
    if (line.startsWith('#### ')) {
      out.push(
        <h4 key={`${keyPrefix}-h4-${i}`} className="pt-2 text-sm font-semibold text-slate-100">
          {renderInline(line.slice(5).trim())}
        </h4>,
      )
      i++
      continue
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const qLines: string[] = []
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ''))
        i++
      }
      out.push(
        <div
          key={`${keyPrefix}-quote-${i}`}
          className="rounded-xl border border-orange-500/30 bg-orange-950/20 px-4 py-3 text-sm leading-relaxed text-orange-100/90 space-y-1"
        >
          {qLines.map((ql, qi) => (
            <p key={qi}>{renderInline(ql)}</p>
          ))}
        </div>,
      )
      continue
    }

    // Markdown Table
    if (trimmed.startsWith('|') && i + 1 < lines.length && lines[i + 1].trim().startsWith('|')) {
      const tLines: string[] = []
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        tLines.push(lines[i].trim())
        i++
      }
      const parseRow = (r: string) =>
        r
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim())
      const headers = parseRow(tLines[0])
      const dataRows = tLines.slice(2).map(parseRow)
      out.push(
        <div key={`${keyPrefix}-tbl-${i}`} className="overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/90 text-slate-300">
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi} className="px-3.5 py-2.5 font-semibold">
                    {renderInline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 bg-slate-950/50 text-slate-300">
              {dataRows.map((row, ri) => (
                <tr key={ri} className="hover:bg-slate-900/40">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-3.5 py-2 leading-relaxed">
                      {renderInline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      )
      continue
    }

    // Unordered or Ordered List
    if (/^(\*|-|\d+\.)\s+/.test(trimmed)) {
      const items: { indent: number; ordered: boolean; content: string }[] = []
      while (i < lines.length && /^\s*(\*|-|\d+\.)\s+/.test(lines[i])) {
        const rawLine = lines[i]
        const leadSpaces = rawLine.match(/^\s*/)?.[0].length || 0
        const ordered = /^\s*\d+\.\s+/.test(rawLine)
        const content = rawLine.replace(/^\s*(\*|-|\d+\.)\s+/, '').trim()
        items.push({ indent: leadSpaces, ordered, content })
        i++
      }
      out.push(
        <ul key={`${keyPrefix}-list-${i}`} className="space-y-1.5 text-sm leading-relaxed text-slate-300">
          {items.map((it, li) => (
            <li
              key={li}
              style={{ paddingLeft: `${Math.min(it.indent * 6, 36)}px` }}
              className="flex items-start gap-2"
            >
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-400" />
              <span className="min-w-0 flex-1">{renderInline(it.content)}</span>
            </li>
          ))}
        </ul>,
      )
      continue
    }

    // Regular paragraph
    const pLines: string[] = [trimmed]
    i++
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      lines[i].trim() !== '---' &&
      !lines[i].startsWith('#') &&
      !lines[i].trim().startsWith('```') &&
      !lines[i].trim().startsWith('>') &&
      !lines[i].trim().startsWith('|') &&
      !/^\s*(\*|-|\d+\.)\s+/.test(lines[i])
    ) {
      pLines.push(lines[i].trim())
      i++
    }
    out.push(
      <p key={`${keyPrefix}-p-${i}`} className="text-sm leading-relaxed text-slate-300">
        {renderInline(pLines.join(' '))}
      </p>,
    )
  }

  return out
}

export function HandbookPage() {
  const [data, setData] = useState<HandbookResponse | null>(null)
  const [err, setErr] = useState('')
  const [query, setQuery] = useState('')
  const [copiedKey, setCopiedKey] = useState('')

  useEffect(() => {
    apiFetch<HandbookResponse>(withLang('/api/v1/handbook'))
      .then(setData)
      .catch((e: any) => setErr(e.message || tr('Handbuch konnte nicht geladen werden')))
  }, [])

  const copyCode = (key: string, val: string) => {
    navigator.clipboard.writeText(val)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 1800)
  }

  const parsed = useMemo(() => {
    if (!data?.markdown) return { intro: '', chapters: [] as Chapter[] }
    return splitChapters(data.markdown)
  }, [data?.markdown])

  const filteredChapters = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return parsed.chapters
    return parsed.chapters.filter(
      (c) => c.title.toLowerCase().includes(q) || c.body.toLowerCase().includes(q),
    )
  }, [parsed.chapters, query])

  if (err) {
    return (
      <div className="card space-y-3">
        <p className="text-sm text-red-400">{err}</p>
        <a href={withBase(withLang('/api/v1/handbook/download'))} className="btn-secondary inline-flex">
          <Download className="h-4 w-4" /> {tr('Handbuch direkt herunterladen')}
        </a>
      </div>
    )
  }

  if (!data) {
    return <div className="text-sm text-slate-400">{tr('Lade Benutzer- & Sicherheitshandbuch...')}</div>
  }

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className="card border-brand-500/30 bg-gradient-to-br from-slate-900 via-slate-900 to-brand-950/30 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-brand-500/20 text-brand-300 ring-1 ring-brand-500/40">
              <BookOpen className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">{data.title}</h1>
              <p className="mt-1 text-sm text-slate-300">
                {tr('Ablauf, Einrichtung, Zielsysteme, Rollen und Sicherheit')}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 print:hidden">
            <a
              href={withBase(withLang(data.download_url || '/api/v1/handbook/download'))}
              className="btn-primary text-xs"
              title={tr('Handbuch als Markdown-Datei (.md) speichern')}
            >
              <Download className="h-4 w-4" /> {tr('Handbuch (.md) herunterladen')}
            </a>
            <button
              type="button"
              onClick={() => window.print()}
              className="btn-secondary text-xs"
              title={tr('Über den Browser-Druckdialog als PDF speichern oder ausdrucken')}
            >
              <Printer className="h-4 w-4" /> {tr('Drucken / PDF')}
            </button>
          </div>
        </div>

        {parsed.intro && (
          <div className="border-t border-slate-800/80 pt-3 text-sm leading-relaxed text-slate-300 space-y-2">
            {renderBlocks(parsed.intro, copiedKey, copyCode, 'intro')}
          </div>
        )}

        {/* Search Input */}
        <div className="relative print:hidden">
          <Search className="pointer-events-none absolute left-3.5 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={tr('Im Handbuch filtern (z. B. Token, Agent, Rolle, Rollback)...')}
            className="input pl-10 text-sm"
          />
        </div>
      </div>

      {/* Content + Sticky Table of Contents */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-6 lg:col-span-9">
          {filteredChapters.map((ch, idx) => {
            const isSecurity = ch.title.toLowerCase().includes(LANG === 'de' ? 'sicherheit' : 'security')
            const isTray = ch.title.toLowerCase().includes('tray')
            return (
              <section
                key={ch.id}
                id={ch.id}
                className={`card scroll-mt-6 space-y-3.5 ${
                  isSecurity
                    ? 'border-emerald-500/35 bg-slate-900/80'
                    : isTray
                    ? 'border-sky-500/30 bg-slate-900/80'
                    : ''
                }`}
              >
                <div className="flex items-center gap-2.5 border-b border-slate-800 pb-3">
                  {isSecurity ? (
                    <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
                  ) : isTray ? (
                    <Monitor className="h-5 w-5 shrink-0 text-sky-400" />
                  ) : (
                    <BookOpen className="h-5 w-5 shrink-0 text-brand-400" />
                  )}
                  <h2 className="text-lg font-bold text-white">{ch.title}</h2>
                </div>
                <div className="space-y-3">
                  {renderBlocks(ch.body, copiedKey, copyCode, `ch-${idx}`)}
                </div>
              </section>
            )
          })}

          {filteredChapters.length === 0 && (
            <div className="card py-10 text-center text-sm text-slate-400">
              {tr('Kein Kapitel enthält den Suchbegriff „')}{query}“.
            </div>
          )}
        </div>

        {/* Sticky Chapter Navigation */}
        <aside className="lg:col-span-3 print:hidden">
          <div className="card sticky top-6 space-y-2.5 p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {tr('Kapitel-Übersicht')}
            </div>
            <nav className="space-y-1">
              {parsed.chapters.map((ch) => (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => {
                    const el = document.getElementById(ch.id)
                    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
                  }}
                  className="flex w-full items-start gap-1.5 rounded-lg px-2 py-1.5 text-left text-xs text-slate-300 transition hover:bg-slate-800/70 hover:text-white"
                >
                  <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-brand-400" />
                  <span className="leading-snug">{ch.title}</span>
                </button>
              ))}
            </nav>
            <div className="border-t border-slate-800 pt-2.5">
              <a
                href={withBase(withLang(data.download_url || '/api/v1/handbook/download'))}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-800/80 px-3 py-2 text-xs font-medium text-brand-200 hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" /> {tr('Als .md herunterladen')}
              </a>
            </div>
          </div>
        </aside>
      </div>
    </div>
  )
}

import React, { useEffect, useRef, useState } from 'react'
import { X, Terminal, CheckCircle2, RotateCcw, AlertTriangle, Loader2 } from 'lucide-react'
import { withBase, apiFetch, Deployment, Role, ROLE_LABELS } from '../api'
import { tr, tMsg } from '../i18n'

export function RoleBadge({ role }: { role?: Role | string }) {
  const r = (role || 'none') as Role
  const styles: Record<Role, string> = {
    admin: 'bg-lime-500/20 text-lime-300 border-lime-500/40',
    releaser: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    editor: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
    viewer: 'bg-slate-700/60 text-slate-300 border-slate-600',
    none: 'bg-red-500/15 text-red-300 border-red-500/30',
  }
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${styles[r] || styles.viewer}`}>
      {ROLE_LABELS[r] || r}
    </span>
  )
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    draft: { label: tr('Entwurf'), cls: 'bg-orange-500/15 text-orange-300 border-orange-500/40' },
    published: { label: tr('Veröffentlicht'), cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40' },
    active: { label: tr('Aktiv'), cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' },
    running: { label: tr('Läuft...'), cls: 'bg-brand-500/20 text-brand-300 border-brand-500/40 animate-pulse' },
    pending: { label: tr('Wartend'), cls: 'bg-slate-700 text-slate-300 border-slate-600' },
    rolled_back: { label: tr('Auto-Rollback'), cls: 'bg-orange-500/20 text-orange-200 border-orange-500/50' },
    failed: { label: tr('Fehlgeschlagen'), cls: 'bg-red-500/20 text-red-300 border-red-500/40' },
    archived: { label: tr('Archiviert'), cls: 'bg-slate-800 text-slate-400 border-slate-700' },
  }
  const item = map[status] || { label: status, cls: 'bg-slate-800 text-slate-300 border-slate-700' }
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${item.cls}`}>
      {item.label}
    </span>
  )
}

export function LiveLogModal({
  deploymentId,
  onClose,
  onFinished,
}: {
  deploymentId: string
  onClose: () => void
  onFinished?: () => void
}) {
  const [dep, setDep] = useState<Deployment | null>(null)
  const [lines, setLines] = useState<string[]>([])
  const [done, setDone] = useState(false)
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    let active = true
    apiFetch<{ deployment: Deployment }>(`/api/v1/deployments/${deploymentId}`)
      .then((res) => {
        if (!active) return
        setDep(res.deployment)
      })
      .catch(() => {})

    const es = new EventSource(withBase(`/api/v1/deployments/${deploymentId}/stream`))
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data)
        if (msg.type === 'log' && msg.line) {
          setLines((prev) => [...prev, msg.line])
        } else if (msg.type === 'done') {
          setDone(true)
          es.close()
          apiFetch<{ deployment: Deployment }>(`/api/v1/deployments/${deploymentId}`)
            .then((res) => {
              if (active) setDep(res.deployment)
              onFinished?.()
            })
            .catch(() => {})
        }
      } catch {}
    }
    es.onerror = () => {
      es.close()
    }
    return () => {
      active = false
      es.close()
    }
  }, [deploymentId])

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [lines])

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-3">
            <Terminal className="h-5 w-5 text-brand-400" />
            <div>
              <h3 className="font-semibold text-white">
                {tr('Live-Protokoll:')} {dep ? `${dep.action === 'restore' ? 'Restore' : 'Commit'} ${dep.version_tag} → ${dep.target_name}` : tr('Lade...')}
              </h3>
              <p className="text-xs text-slate-400">
                {tr('Deployment-ID:')} {deploymentId.slice(0, 8)} {dep?.duration_ms ? `• ${(dep.duration_ms / 1000).toFixed(1)}s` : ''}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            {dep && <StatusBadge status={dep.status} />}
            <button onClick={onClose} className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white">
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto bg-slate-950 p-4 font-mono text-xs leading-relaxed">
          {lines.length === 0 && !done && (
            <div className="flex items-center gap-2 text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin" /> {tr('Verbinde mit Zielsystem...')}
            </div>
          )}
          {lines.map((line, i) => {
            const cls = line.includes('[ERROR]')
              ? 'text-red-400'
              : line.includes('[WARN]')
                ? 'text-orange-300'
                : line.includes('[SUCCESS]')
                  ? 'text-emerald-400 font-semibold'
                  : 'text-slate-300'
            return (
              <div key={i} className={`whitespace-pre-wrap break-all py-0.5 ${cls}`}>
                {tMsg(line)}
              </div>
            )
          })}
          <div ref={bottomRef} />
        </div>

        {dep && dep.status !== 'running' && dep.status !== 'pending' && (
          <div className="flex items-center justify-between border-t border-slate-800 bg-slate-900 px-5 py-3 text-sm">
            <div className="flex items-center gap-2">
              {dep.status === 'active' && (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <span className="text-emerald-300">{tr('Erfolgreich aktiviert & verifiziert.')}</span>
                </>
              )}
              {dep.status === 'rolled_back' && (
                <>
                  <RotateCcw className="h-4 w-4 text-orange-400" />
                  <span className="text-orange-200">{tr('Fehler erkannt – automatischer Rollback erfolgreich durchgeführt.')}</span>
                </>
              )}
              {dep.status === 'failed' && (
                <>
                  <AlertTriangle className="h-4 w-4 text-red-400" />
                  <span className="text-red-300">{tMsg(dep.error_message) || tr('Vorgang fehlgeschlagen.')}</span>
                </>
              )}
            </div>
            <button onClick={onClose} className="btn-secondary">
              {tr('Schließen')}
            </button>
          </div>
        )}
      </div>
    </div>
  )
}

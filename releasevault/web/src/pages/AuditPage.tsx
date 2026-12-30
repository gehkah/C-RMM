import React, { useEffect, useState } from 'react'
import { ClipboardList, RefreshCw } from 'lucide-react'
import { apiFetch, AuditLog, fmtDate } from '../api'
import { tr } from '../i18n'

export function AuditPage() {
  const [logs, setLogs] = useState<AuditLog[]>([])
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const res = await apiFetch<{ logs: AuditLog[] }>('/api/v1/audit?limit=200')
      setLogs(res.logs || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">{tr('Audit-Protokoll')}</h1>
          <p className="text-sm text-slate-400">
            {tr('Lückenlose Nachvollziehbarkeit aller Benutzeraktionen, KI-Uploads, Commits und Restores')}
          </p>
        </div>
        <button onClick={load} className="btn-secondary">
          <RefreshCw className="h-4 w-4" /> {tr('Aktualisieren')}
        </button>
      </div>

      <div className="card overflow-x-auto">
        {loading ? (
          <div className="py-6 text-sm text-slate-400">{tr('Lade Audit-Log...')}</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-3">{tr('Zeitpunkt')}</th>
                <th className="py-2 pr-3">{tr('Akteur')}</th>
                <th className="py-2 pr-3">{tr('Aktion')}</th>
                <th className="py-2 pr-3">{tr('Ressource')}</th>
                <th className="py-2 pr-3">Details</th>
                <th className="py-2">IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 whitespace-nowrap text-slate-400">{fmtDate(l.created_at)}</td>
                  <td className="py-2.5 pr-3 font-medium text-slate-200">{l.actor_name}</td>
                  <td className="py-2.5 pr-3 font-mono text-brand-300">{l.action}</td>
                  <td className="py-2.5 pr-3 text-slate-400">
                    {l.resource_type} {l.resource_id ? `(${l.resource_id.slice(0, 12)})` : ''}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{l.details || '–'}</td>
                  <td className="py-2.5 font-mono text-slate-500">{l.ip_address || '–'}</td>
                </tr>
              ))}
              {logs.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    <ClipboardList className="mx-auto mb-2 h-6 w-6 text-slate-600" />
                    {tr('Noch keine Einträge vorhanden.')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

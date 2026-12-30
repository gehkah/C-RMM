import React, { useEffect, useState } from 'react'
import { Server, Plus, Trash2, RefreshCw, Download, Copy, Check, Terminal } from 'lucide-react'
import { withBase, apiFetch, Agent, fmtBytes, fmtDate, hasRole, MeResponse } from '../api'
import { tr } from '../i18n'

export function AgentsPage({ me }: { me: MeResponse }) {
  const [agents, setAgents] = useState<Agent[]>([])
  const [publicURL, setPublicURL] = useState(me.public_url)
  const [downloads, setDownloads] = useState<{ name: string; size: number; url: string }[]>([])
  const [newName, setNewName] = useState('')
  const [revealed, setRevealed] = useState<{ name: string; token: string } | null>(null)
  const [copied, setCopied] = useState('')
  const [err, setErr] = useState('')

  const isAdmin = hasRole(me.global_role, 'admin')

  const load = async () => {
    const res = await apiFetch<{ agents: Agent[]; public_url: string }>('/api/v1/agents')
    setAgents(res.agents || [])
    if (res.public_url) setPublicURL(res.public_url)
    const dl = await apiFetch<{ files: { name: string; size: number; url: string }[] }>('/api/v1/downloads')
    setDownloads(dl.files || [])
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 10000)
    return () => clearInterval(id)
  }, [])

  const createAgent = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    try {
      const res = await apiFetch<{ agent: Agent; raw_token: string; public_url: string }>('/api/v1/agents', {
        method: 'POST',
        body: JSON.stringify({ name: newName }),
      })
      setNewName('')
      setRevealed({ name: res.agent.name, token: res.raw_token })
      if (res.public_url) setPublicURL(res.public_url)
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const rotateToken = async (a: Agent) => {
    if (!confirm(tr`Token für Agent "${a.name}" neu generieren? Der bisherige Agent verliert sofort die Verbindung.`)) return
    const res = await apiFetch<{ raw_token: string }>(`/api/v1/agents/${a.id}/rotate-token`, { method: 'POST' })
    setRevealed({ name: a.name, token: res.raw_token })
    load()
  }

  const removeAgent = async (a: Agent) => {
    if (!confirm(tr`Agent "${a.name}" wirklich löschen?`)) return
    await apiFetch(`/api/v1/agents/${a.id}`, { method: 'DELETE' })
    load()
  }

  const copyText = (key: string, txt: string) => {
    navigator.clipboard.writeText(txt)
    setCopied(key)
    setTimeout(() => setCopied(''), 2000)
  }

  const linuxCmd = revealed
    ? `curl -fsSL -H "Authorization: Bearer ${revealed.token}" "${publicURL}/downloads/releasevault-agent-linux-amd64" -o /usr/local/bin/releasevault-agent && chmod +x /usr/local/bin/releasevault-agent && sudo /usr/local/bin/releasevault-agent install-service --server "${publicURL}" --token "${revealed.token}"`
    : ''

  const windowsCmd = revealed
    ? `New-Item -ItemType Directory -Force -Path "C:\\Program Files\\ReleaseVault" | Out-Null; Invoke-WebRequest -Headers @{ Authorization = "Bearer ${revealed.token}" } -Uri "${publicURL}/downloads/releasevault-agent-windows-amd64.exe" -OutFile "C:\\Program Files\\ReleaseVault\\releasevault-agent.exe"; & "C:\\Program Files\\ReleaseVault\\releasevault-agent.exe" install-service --server "${publicURL}" --token "${revealed.token}"`
    : ''

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">{tr('Zielsystem-Agents (Linux & Windows)')}</h1>
        <p className="text-sm text-slate-400">
          {tr('Agents verbinden sich ausgehend per HTTPS/WSS – auf produktiven Servern müssen keine Firewall-Ports geöffnet werden.')}
        </p>
      </div>

      {isAdmin && (
        <form onSubmit={createAgent} className="card flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label className="mb-1 block text-xs text-slate-300">{tr('Neuen Agent registrieren (z. B. prod-linux-01 oder win-iis-02)')}</label>
            <input className="input" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={tr('Server-Name')} required />
          </div>
          <button type="submit" className="btn-primary">
            <Plus className="h-4 w-4" /> {tr('Agent anlegen & Token erzeugen')}
          </button>
          {err && <p className="w-full text-sm text-red-400">{err}</p>}
        </form>
      )}

      {/* Newly created / rotated token + copy-paste install commands */}
      {revealed && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-emerald-300">
              {tr('Agent-Token für „')}{revealed.name}{tr('“ (wird nur einmal angezeigt!)')}
            </h3>
            <button onClick={() => setRevealed(null)} className="text-xs text-slate-400 hover:text-white">
              {tr('Ausblenden')}
            </button>
          </div>
          <div className="flex items-center gap-2 rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300">
            <span className="flex-1 break-all">{revealed.token}</span>
            <button onClick={() => copyText('tok', revealed.token)} className="btn-secondary py-1 px-2 text-xs">
              {copied === 'tok' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            </button>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-2 flex items-center justify-between text-xs font-semibold text-slate-300">
                <span className="inline-flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-brand-400" /> {tr('Linux (systemd-Dienst, 1-Zeiler)')}
                </span>
                <button onClick={() => copyText('lin', linuxCmd)} className="text-brand-400 hover:underline">
                  {copied === 'lin' ? tr('Kopiert!') : tr('Kopieren')}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-slate-300">{linuxCmd}</pre>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-2 flex items-center justify-between text-xs font-semibold text-slate-300">
                <span className="inline-flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-sky-400" /> {tr('Windows (PowerShell als Admin → Windows-Dienst)')}
                </span>
                <button onClick={() => copyText('win', windowsCmd)} className="text-brand-400 hover:underline">
                  {copied === 'win' ? tr('Kopiert!') : tr('Kopieren')}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-slate-300">{windowsCmd}</pre>
            </div>
          </div>
        </div>
      )}

      {/* Agent Table */}
      <div className="card overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="py-2 pr-3">Status</th>
              <th className="py-2 pr-3">Name</th>
              <th className="py-2 pr-3">Hostname</th>
              <th className="py-2 pr-3">System</th>
              <th className="py-2 pr-3">{tr('Zuletzt gesehen')}</th>
              {isAdmin && <th className="py-2 text-right">{tr('Aktionen')}</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {agents.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-400">
                  {tr('Noch keine Agents registriert.')}
                </td>
              </tr>
            ) : (
              agents.map((a) => (
                <tr key={a.id}>
                  <td className="py-3 pr-3">
                    {a.online ? (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                        <span className="h-2 w-2 rounded-full bg-emerald-400" /> Online
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-medium text-slate-400">
                        <span className="h-2 w-2 rounded-full bg-slate-500" /> Offline
                      </span>
                    )}
                  </td>
                  <td className="py-3 pr-3 font-medium text-white">{a.name}</td>
                  <td className="py-3 pr-3 font-mono text-xs text-slate-300">{a.hostname || '–'}</td>
                  <td className="py-3 pr-3 text-xs text-slate-300">
                    {a.os ? `${a.os}/${a.arch}` : '–'} {a.agent_version ? `(v${a.agent_version})` : ''}
                  </td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{fmtDate(a.last_seen_at)}</td>
                  {isAdmin && (
                    <td className="py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => rotateToken(a)}
                          title={tr('Neues Token generieren (widerruft bisheriges Token!)')}
                          className="btn-secondary px-2.5 py-1 text-xs"
                        >
                          <RefreshCw className="h-3.5 w-3.5" /> {tr('Token neu')}
                        </button>
                        <button onClick={() => removeAgent(a)} title={tr('Löschen')} className="btn-danger px-2 py-1 text-xs">
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Precompiled Downloads */}
      <div className="card">
        <div className="mb-3 flex items-center gap-2">
          <Download className="h-5 w-5 text-brand-400" />
          <h2 className="font-semibold text-white">{tr('Vorkompilierte Agent- & CLI-Binaries')}</h2>
        </div>
        {downloads.length === 0 ? (
          <p className="text-sm text-slate-400">
            {tr('Im Docker-Image werden alle Binaries für Linux (amd64/arm64) und Windows (amd64) automatisch hier bereitgestellt.')}
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {downloads.map((f) => (
              <a
                key={f.name}
                href={withBase(f.url)}
                download
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-sm transition hover:border-brand-500/60"
              >
                <div className="flex items-center gap-2.5 truncate">
                  <Server className="h-4 w-4 shrink-0 text-brand-400" />
                  <span className="truncate font-mono text-xs text-slate-200">{f.name}</span>
                </div>
                <span className="ml-2 shrink-0 text-xs text-slate-500">{fmtBytes(f.size)}</span>
              </a>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

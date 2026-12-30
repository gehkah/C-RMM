import React, { useEffect, useState } from 'react'
import { Users, KeyRound, Mail, Package, Send, Plus, Trash2, Shield, Edit2, Copy, Check, X } from 'lucide-react'
import { apiFetch, APIToken, ChocoRepoSettings, fmtDate, Project, Role, SMTPSettings, User } from '../api'
import { RoleBadge } from '../components/Badges'
import { APP_NAME } from '../brand'
import { tr, tMsg } from '../i18n'

export function UsersPage() {
  const [tab, setTab] = useState<'users' | 'tokens' | 'smtp' | 'choco'>('users')
  const [users, setUsers] = useState<User[]>([])
  const [projects, setProjects] = useState<Project[]>([])
  const [tokens, setTokens] = useState<APIToken[]>([])
  const [err, setErr] = useState('')
  const [okMsg, setOkMsg] = useState('')

  // Create / Edit User modal
  const [editingUser, setEditingUser] = useState<User | null>(null)
  const [showUserModal, setShowUserModal] = useState(false)
  const [uUsername, setUUsername] = useState('')
  const [uDisplay, setUDisplay] = useState('')
  const [uEmail, setUEmail] = useState('')
  const [uPassword, setUPassword] = useState('')
  const [uRole, setURole] = useState<Role>('viewer')
  const [uActive, setUActive] = useState(true)
  const [uRestrict, setURestrict] = useState(false)
  const [uSendMail, setUSendMail] = useState(true)

  // Project Permissions Modal
  const [permUser, setPermUser] = useState<User | null>(null)
  const [permMap, setPermMap] = useState<Record<string, string>>({})
  const [permSendInvite, setPermSendInvite] = useState(true)

  // API Token Creation
  const [tName, setTName] = useState('')
  const [tRole, setTRole] = useState<Role>('editor')
  const [tProjectId, setTProjectId] = useState('')
  const [tDays, setTDays] = useState(365)
  const [createdToken, setCreatedToken] = useState('')
  const [copied, setCopied] = useState(false)

  // SMTP Configuration
  const [smtp, setSmtp] = useState<SMTPSettings>({
    enabled: false,
    host: '',
    port: 587,
    tls_mode: 'starttls',
    insecure_skip_verify: false,
    username: '',
    has_password: false,
    from_address: '',
    from_name: APP_NAME,
    delivery_mode: 'digest',
    digest_interval_hours: 4,
    immediate_alert_on_failure: true,
    notify_welcome_user: true,
    notify_project_access: true,
    notify_release_created: true,
    notify_deployment_result: true,
  })
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpClearPassword, setSmtpClearPassword] = useState(false)
  const [savingSmtp, setSavingSmtp] = useState(false)
  const [testEmail, setTestEmail] = useState('')
  const [testingSmtp, setTestingSmtp] = useState(false)
  const [sendingDigest, setSendingDigest] = useState(false)

  // Chocolatey Repo Configuration
  const [choco, setChoco] = useState<ChocoRepoSettings>({
    enabled: false,
    repo_url: '',
    has_api_key: false,
    insecure_skip_verify: false,
    auto_stamp_version: true,
  })
  const [chocoApiKey, setChocoApiKey] = useState('')
  const [chocoClearKey, setChocoClearKey] = useState(false)
  const [savingChoco, setSavingChoco] = useState(false)
  const [testingChoco, setTestingChoco] = useState(false)

  const load = async () => {
    const [uRes, pRes, tRes, sRes, cRes] = await Promise.all([
      apiFetch<{ users: User[] }>('/api/v1/users'),
      apiFetch<{ projects: Project[] }>('/api/v1/projects'),
      apiFetch<{ tokens: APIToken[] }>('/api/v1/tokens'),
      apiFetch<{ smtp: SMTPSettings }>('/api/v1/settings/smtp'),
      apiFetch<{ choco: ChocoRepoSettings }>('/api/v1/settings/choco'),
    ])
    setUsers(uRes.users || [])
    setProjects(pRes.projects || [])
    setTokens(tRes.tokens || [])
    if (sRes?.smtp) {
      setSmtp(sRes.smtp)
    }
    if (cRes?.choco) {
      setChoco(cRes.choco)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const openCreateUser = () => {
    setEditingUser(null)
    setUUsername('')
    setUDisplay('')
    setUEmail('')
    setUPassword('')
    setURole('editor')
    setUActive(true)
    setURestrict(true)
    setUSendMail(true)
    setErr('')
    setShowUserModal(true)
  }

  const openEditUser = (u: User) => {
    setEditingUser(u)
    setUUsername(u.username)
    setUDisplay(u.display_name)
    setUEmail(u.email)
    setUPassword('')
    setURole(u.role)
    setUActive(u.is_active)
    setURestrict(u.restrict_to_assigned_projects)
    setUSendMail(false)
    setErr('')
    setShowUserModal(true)
  }

  const saveUser = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    setOkMsg('')
    try {
      if (editingUser) {
        await apiFetch(`/api/v1/users/${editingUser.id}`, {
          method: 'PUT',
          body: JSON.stringify({
            display_name: uDisplay,
            email: uEmail,
            role: uRole,
            is_active: uActive,
            restrict_to_assigned_projects: uRestrict,
            new_password: uPassword,
            send_credentials_email: uSendMail && !!uPassword,
          }),
        })
      } else {
        await apiFetch('/api/v1/users', {
          method: 'POST',
          body: JSON.stringify({
            username: uUsername,
            display_name: uDisplay,
            email: uEmail,
            password: uPassword,
            role: uRole,
            restrict_to_assigned_projects: uRestrict,
            send_welcome_email: uSendMail,
          }),
        })
      }
      setShowUserModal(false)
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const deleteUser = async (u: User) => {
    if (!confirm(tr`Benutzer "${u.username}" dauerhaft löschen?`)) return
    try {
      await apiFetch(`/api/v1/users/${u.id}`, { method: 'DELETE' })
      load()
    } catch (e: any) {
      alert(e.message)
    }
  }

  const openPermissions = async (u: User) => {
    const res = await apiFetch<{ permissions: { project_id: string; role: string }[] }>(`/api/v1/users/${u.id}/permissions`)
    const m: Record<string, string> = {}
    for (const p of res.permissions || []) {
      m[p.project_id] = p.role
    }
    setPermMap(m)
    setPermSendInvite(true)
    setPermUser(u)
  }

  const savePermissions = async () => {
    if (!permUser) return
    await apiFetch(`/api/v1/users/${permUser.id}/permissions`, {
      method: 'PUT',
      body: JSON.stringify({
        permissions: permMap,
        send_invite_email: permSendInvite,
      }),
    })
    setPermUser(null)
    setOkMsg(tr`Projekt-Berechtigungen für @${permUser.username} gespeichert.`)
    load()
  }

  const createToken = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    try {
      const res = await apiFetch<{ raw_token: string }>('/api/v1/tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: tName,
          role: tRole,
          project_id: tProjectId || null,
          expires_days: tDays,
        }),
      })
      setCreatedToken(res.raw_token)
      setTName('')
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const deleteToken = async (id: string) => {
    if (!confirm(tr('API-Token sofort widerrufen?'))) return
    await apiFetch(`/api/v1/tokens/${id}`, { method: 'DELETE' })
    load()
  }

  const saveSmtpSettings = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingSmtp(true)
    setErr('')
    setOkMsg('')
    try {
      const updatePw = smtpClearPassword || smtpPassword.length > 0
      const res = await apiFetch<{ smtp: SMTPSettings }>('/api/v1/settings/smtp', {
        method: 'PUT',
        body: JSON.stringify({
          ...smtp,
          password: smtpClearPassword ? '' : smtpPassword,
          update_password: updatePw,
        }),
      })
      setSmtp(res.smtp)
      setSmtpPassword('')
      setSmtpClearPassword(false)
      setOkMsg(tr('SMTP- & Benachrichtigungs-Einstellungen wurden verschlüsselt gespeichert.'))
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setSavingSmtp(false)
    }
  }

  const sendSmtpTest = async () => {
    setTestingSmtp(true)
    setErr('')
    setOkMsg('')
    try {
      const res = await apiFetch<{ to: string }>('/api/v1/settings/smtp/test', {
        method: 'POST',
        body: JSON.stringify({ to_email: testEmail }),
      })
      setOkMsg(tr`Test-E-Mail erfolgreich an ${res.to} zugestellt!`)
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setTestingSmtp(false)
    }
  }

  const sendDigestNow = async () => {
    setSendingDigest(true)
    setErr('')
    setOkMsg('')
    try {
      const res = await apiFetch<{ status: string; message: string }>('/api/v1/settings/smtp/send-digest', {
        method: 'POST',
        body: JSON.stringify({}),
      })
      setOkMsg(tMsg(res.message))
      await load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setSendingDigest(false)
    }
  }

  const saveChocoSettings = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingChoco(true)
    setErr('')
    setOkMsg('')
    try {
      const updateKey = chocoClearKey || chocoApiKey.trim().length > 0
      const res = await apiFetch<{ choco: ChocoRepoSettings }>('/api/v1/settings/choco', {
        method: 'PUT',
        body: JSON.stringify({
          ...choco,
          api_key: chocoClearKey ? '' : chocoApiKey.trim(),
          update_api_key: updateKey,
        }),
      })
      setChoco(res.choco)
      setChocoApiKey('')
      setChocoClearKey(false)
      setOkMsg(tr('Chocolatey-Repository & API-Key wurden AES-256-GCM-verschlüsselt gespeichert.'))
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setSavingChoco(false)
    }
  }

  const testChocoFeed = async () => {
    setTestingChoco(true)
    setErr('')
    setOkMsg('')
    try {
      const res = await apiFetch<{ message: string }>('/api/v1/settings/choco/test', {
        method: 'POST',
        body: JSON.stringify({
          repo_url: choco.repo_url,
          api_key: chocoApiKey.trim(),
          insecure_skip_verify: choco.insecure_skip_verify,
        }),
      })
      setOkMsg(tMsg(res.message))
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setTestingChoco(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">{tr('Benutzer, API-Tokens & System-Anbindungen')}</h1>
          <p className="text-sm text-slate-400">
            {tr('Steuere Team-Berechtigungen, API-Tokens, SMTP-Benachrichtigungen sowie die Chocolatey-Repository-Anbindung.')}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => setTab('users')} className={tab === 'users' ? 'btn-primary' : 'btn-secondary'}>
            <Users className="h-4 w-4" /> {tr('Benutzer (')}{users.length})
          </button>
          <button onClick={() => setTab('tokens')} className={tab === 'tokens' ? 'btn-primary' : 'btn-secondary'}>
            <KeyRound className="h-4 w-4" /> {tr('KI- & API-Tokens (')}{tokens.length})
          </button>
          <button onClick={() => setTab('smtp')} className={tab === 'smtp' ? 'btn-primary' : 'btn-secondary'}>
            <Mail className="h-4 w-4" /> {tr('E-Mail / SMTP')} {smtp.enabled ? tr('• Aktiv') : ''}
          </button>
          <button onClick={() => setTab('choco')} className={tab === 'choco' ? 'btn-primary' : 'btn-secondary'}>
            <Package className="h-4 w-4" /> {tr('Chocolatey Repo')} {choco.enabled ? tr('• Aktiv') : ''}
          </button>
        </div>
      </div>

      {err && (
        <div className="flex items-center justify-between rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-sm text-red-300">
          <span>{err}</span>
          <button onClick={() => setErr('')} className="ml-3 text-red-300 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {okMsg && (
        <div className="flex items-center justify-between rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-300">
          <span>{okMsg}</span>
          <button onClick={() => setOkMsg('')} className="ml-3 text-emerald-300 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {tab !== 'smtp' && tab !== 'choco' && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs">
            <RoleBadge role="viewer" />
            <p className="mt-2 text-slate-400">{tr('Darf Projekte, Historie, Diffs einsehen & den Workspace (.zip) herunterladen.')}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs">
            <RoleBadge role="editor" />
            <p className="mt-2 text-slate-400">{tr('Darf zusätzlich per CLI / Web-UI Entwürfe hochladen & Change-Notizen pflegen.')}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs">
            <RoleBadge role="releaser" />
            <p className="mt-2 text-slate-400">{tr('Darf zusätzlich Ziele konfigurieren, per „Commit“ veröffentlichen & 1-Klick-Restores auslösen.')}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs">
            <RoleBadge role="admin" />
            <p className="mt-2 text-slate-400">{tr('Vollzugriff inkl. Benutzerverwaltung, Projekt-Rechte, Agents, SMTP & Audit-Log.')}</p>
          </div>
        </div>
      )}

      {tab === 'users' && (
        <div className="card space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-white">{tr('Benutzerkonten')}</h2>
            <button onClick={openCreateUser} className="btn-primary">
              <Plus className="h-4 w-4" /> {tr('Benutzer anlegen')}
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-3">{tr('Benutzer')}</th>
                  <th className="py-2 pr-3">{tr('Globale Rolle')}</th>
                  <th className="py-2 pr-3">{tr('Projektzugriff')}</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">{tr('Letzter Login')}</th>
                  <th className="py-2 text-right">{tr('Aktionen')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-3 pr-3">
                      <div className="font-medium text-white">{u.display_name || u.username}</div>
                      <div className="font-mono text-xs text-slate-400">
                        @{u.username} {u.email ? `• ${u.email}` : tr('• (keine E-Mail hinterlegt)')}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <RoleBadge role={u.role} />
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-300">
                      {u.role === 'admin'
                        ? tr('Alle Projekte (Admin)')
                        : u.restrict_to_assigned_projects
                          ? tr('Nur zugewiesene Projekte')
                          : tr('Alle Projekte (+ Overrides)')}
                    </td>
                    <td className="py-3 pr-3">
                      {u.is_active ? (
                        <span className="text-xs font-medium text-emerald-400">{tr('Aktiv')}</span>
                      ) : (
                        <span className="text-xs font-medium text-red-400">{tr('Deaktiviert')}</span>
                      )}
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-400">{fmtDate(u.last_login_at)}</td>
                    <td className="py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {u.role !== 'admin' && (
                          <button
                            onClick={() => openPermissions(u)}
                            className="btn-secondary px-2.5 py-1 text-xs"
                            title={tr('Projekt-Berechtigungen anpassen')}
                          >
                            <Shield className="h-3.5 w-3.5" /> {tr('Projekte freigeben')}
                          </button>
                        )}
                        <button onClick={() => openEditUser(u)} className="btn-secondary px-2 py-1 text-xs" title={tr('Bearbeiten')}>
                          <Edit2 className="h-3.5 w-3.5" />
                        </button>
                        <button onClick={() => deleteUser(u)} className="btn-danger px-2 py-1 text-xs" title={tr('Löschen')}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'tokens' && (
        <div className="space-y-4">
          <form onSubmit={createToken} className="card space-y-3">
            <h2 className="font-semibold text-white">{tr('Neues API-Token erstellen (z. B. für den KI-Assistenten eines Teammitglieds)')}</h2>
            <p className="text-xs text-slate-400">
              {tr('Tipp für Kollegen mit KI-Assistent: Rolle')} <strong>{tr('Schreiben (Editor)')}</strong> {tr('+ optional Projekt-Scope wählen – so kann die KI des Kollegen den Projektstand ziehen und Entwürfe einreichen, aber niemals ohne deinen „Commit“ live schalten!')}
            </p>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <input className="input" value={tName} onChange={(e) => setTName(e.target.value)} placeholder={tr('Name (z. B. Laptop Büro)')} required />
              <select className="input" value={tRole} onChange={(e) => setTRole(e.target.value as Role)}>
                <option value="viewer">{tr('Nur Lesen / Pull (viewer)')}</option>
                <option value="editor">{tr('Schreiben / KI-Entwürfe (editor)')}</option>
                <option value="releaser">{tr('Veröffentlichen (releaser)')}</option>
                <option value="admin">Administrator (admin)</option>
              </select>
              <select className="input" value={tProjectId} onChange={(e) => setTProjectId(e.target.value)}>
                <option value="">{tr('Alle Projekte')}</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {tr('Nur Projekt:')} {p.name}
                  </option>
                ))}
              </select>
              <div className="flex gap-2">
                <input
                  type="number"
                  className="input w-24"
                  value={tDays}
                  onChange={(e) => setTDays(Number(e.target.value))}
                  min={0}
                  title={tr('Gültigkeit in Tagen (0 = unbegrenzt)')}
                />
                <button type="submit" className="btn-primary flex-1">
                  <Plus className="h-4 w-4" /> {tr('Erstellen')}
                </button>
              </div>
            </div>
          </form>

          {createdToken && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-4">
              <div className="mb-2 flex items-center justify-between text-sm font-semibold text-emerald-300">
                <span>{tr('Neues API-Token (bitte jetzt kopieren – wird nur einmal angezeigt!):')}</span>
                <button onClick={() => setCreatedToken('')} className="text-xs text-slate-400 hover:text-white">
                  {tr('Schließen')}
                </button>
              </div>
              <div className="flex items-center gap-2 rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300">
                <span className="flex-1 break-all">{createdToken}</span>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(createdToken)
                    setCopied(true)
                    setTimeout(() => setCopied(false), 2000)
                  }}
                  className="btn-secondary px-2.5 py-1 text-xs"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>
          )}

          <div className="card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Prefix</th>
                  <th className="py-2 pr-3">{tr('Rolle')}</th>
                  <th className="py-2 pr-3">{tr('Projekt-Scope')}</th>
                  <th className="py-2 pr-3">{tr('Zuletzt genutzt')}</th>
                  <th className="py-2 text-right">{tr('Aktion')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td className="py-3 pr-3 font-medium text-white">{t.name}</td>
                    <td className="py-3 pr-3 font-mono text-xs text-slate-400">{t.token_prefix}</td>
                    <td className="py-3 pr-3">
                      <RoleBadge role={t.role} />
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-300">{t.project_slug || tr('Alle Projekte')}</td>
                    <td className="py-3 pr-3 text-xs text-slate-400">{fmtDate(t.last_used_at)}</td>
                    <td className="py-3 text-right">
                      <button onClick={() => deleteToken(t.id)} className="btn-danger px-2 py-1 text-xs">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
                {tokens.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-400">
                      {tr('Noch keine API-Tokens erstellt.')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'smtp' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <form onSubmit={saveSmtpSettings} className="card space-y-4 lg:col-span-8">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h2 className="font-semibold text-white">{tr('SMTP-Server & Automatische E-Mail-Benachrichtigungen')}</h2>
                <p className="text-xs text-slate-400">
                  {tr('Unterstützt externe Mailserver (STARTTLS 587 / SMTPS 465) ebenso wie interne Relays (Port 25 ohne Auth). Das Passwort wird per AES-256-GCM verschlüsselt gespeichert.')}
                </p>
              </div>
              <label className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-semibold text-white">
                <input
                  type="checkbox"
                  checked={smtp.enabled}
                  onChange={(e) => setSmtp({ ...smtp, enabled: e.target.checked })}
                />
                {tr('Mailversand aktiv')}
              </label>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs text-slate-300">{tr('SMTP-Host / Relay *')}</label>
                <input
                  className="input font-mono"
                  value={smtp.host}
                  onChange={(e) => setSmtp({ ...smtp, host: e.target.value })}
                  placeholder={tr('z. B. smtp.example.com')}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">Port *</label>
                <input
                  type="number"
                  className="input font-mono"
                  value={smtp.port}
                  onChange={(e) => setSmtp({ ...smtp, port: Number(e.target.value) || 587 })}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Verschlüsselungsmodus')}</label>
                <select
                  className="input"
                  value={smtp.tls_mode}
                  onChange={(e) => setSmtp({ ...smtp, tls_mode: e.target.value as any })}
                >
                  <option value="starttls">{tr('STARTTLS (Port 587 / 25 – Standard)')}</option>
                  <option value="tls">{tr('Implizites TLS / SMTPS (Port 465)')}</option>
                  <option value="none">{tr('Kein TLS (Port 25 – internes LAN-Relay)')}</option>
                </select>
              </div>
              <div className="flex flex-col justify-end pb-2">
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={smtp.insecure_skip_verify}
                    onChange={(e) => setSmtp({ ...smtp, insecure_skip_verify: e.target.checked })}
                  />
                  {tr('Selbstsigniertes / internes TLS-Zertifikat akzeptieren')}
                </label>
                {smtp.insecure_skip_verify && (
                  <p className="mt-1 text-[11px] text-orange-300">
                    {tr('⚠ Warnung: TLS-Zertifikatsprüfung deaktiviert – bevorzugt eigene Root-CA verwenden.')}
                  </p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('SMTP-Benutzername (leer lassen bei Relay ohne Auth)')}</label>
                <input
                  className="input font-mono"
                  value={smtp.username}
                  onChange={(e) => setSmtp({ ...smtp, username: e.target.value })}
                  placeholder="optional"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">
                  {tr('SMTP-Passwort')} {smtp.has_password ? tr('(verschlüsselt hinterlegt)') : tr('(kein Passwort gesetzt)')}
                </label>
                <input
                  type="password"
                  className="input"
                  value={smtpPassword}
                  onChange={(e) => {
                    setSmtpPassword(e.target.value)
                    if (e.target.value) setSmtpClearPassword(false)
                  }}
                  placeholder={smtp.has_password ? tr('Leer lassen = bestehendes Passwort behalten') : tr('Optionales SMTP-Passwort')}
                />
                {smtp.has_password && (
                  <label className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-400">
                    <input
                      type="checkbox"
                      checked={smtpClearPassword}
                      onChange={(e) => setSmtpClearPassword(e.target.checked)}
                    />
                    {tr('Gespeichertes Passwort löschen')}
                  </label>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Absender-Adresse (From) *')}</label>
                <input
                  type="email"
                  className="input font-mono"
                  value={smtp.from_address}
                  onChange={(e) => setSmtp({ ...smtp, from_address: e.target.value })}
                  placeholder="releasevault@example.com"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Absender-Anzeigename')}</label>
                <input
                  className="input"
                  value={smtp.from_name}
                  onChange={(e) => setSmtp({ ...smtp, from_name: e.target.value })}
                  placeholder={APP_NAME}
                />
              </div>
            </div>

            <div className="rounded-xl border border-brand-500/30 bg-brand-950/20 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-brand-300">
                  {tr('Versand-Modus für Entwürfe & produktive Commits')}
                </div>
                <span className="rounded bg-brand-600/25 px-2 py-0.5 text-[11px] font-medium text-brand-200">
                  {tr('Anti-Spam / Team-Summary')}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="md:col-span-2">
                  <label className="mb-1 block text-xs text-slate-300">{tr('Zustell-Strategie')}</label>
                  <select
                    className="input"
                    value={smtp.delivery_mode || 'digest'}
                    onChange={(e) => setSmtp({ ...smtp, delivery_mode: e.target.value as 'digest' | 'instant' })}
                  >
                    <option value="digest">{tr('Gebündelte Summary-Mail (empfohlen – kein Spam, 0 Mails bei Ruhe)')}</option>
                    <option value="instant">{tr('Sofort-Mail bei jedem einzelnen Entwurf & Commit')}</option>
                  </select>
                </div>
                {(smtp.delivery_mode || 'digest') === 'digest' && (
                  <div>
                    <label className="mb-1 block text-xs text-slate-300">{tr('Taktung (feste Uhrzeiten)')}</label>
                    <select
                      className="input"
                      value={smtp.digest_interval_hours || 4}
                      onChange={(e) => setSmtp({ ...smtp, digest_interval_hours: Number(e.target.value) })}
                    >
                      <option value={2}>{tr('Alle 2 Stunden')}</option>
                      <option value={4}>{tr('Alle 4 Stunden (08/12/16/20/00/04)')}</option>
                      <option value={6}>{tr('Alle 6 Stunden (06/12/18/00)')}</option>
                      <option value={8}>{tr('Alle 8 Stunden (08/16/00)')}</option>
                      <option value={12}>{tr('Alle 12 Stunden (08/20)')}</option>
                      <option value={24}>{tr('Täglich (00:00)')}</option>
                    </select>
                  </div>
                )}
              </div>

              {(smtp.delivery_mode || 'digest') === 'digest' && (
                <>
                  <label className="flex items-center gap-2.5 text-sm text-slate-200">
                    <input
                      type="checkbox"
                      checked={smtp.immediate_alert_on_failure ?? true}
                      onChange={(e) => setSmtp({ ...smtp, immediate_alert_on_failure: e.target.checked })}
                    />
                    <span>
                      <strong>{tr('Sofort-Alarm bei Fehlern & Auto-Rollbacks:')}</strong> {tr('Fehlgeschlagene Deployments trotzdem sofort per Einzel-Mail melden')}
                    </span>
                  </label>
                  <p className="text-xs text-slate-400">
                    {tr('Im Summary-Modus werden pro Projekt nur produktive Rollouts/Chocolatey-Pushes sowie der jeweils aktuellste offene Entwurf (inkl. Change-Notes & Netto-Dateiliste) zusammengefasst. Wenn im Intervall nichts passiert ist, wird keine E-Mail verschickt.')}
                  </p>
                </>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                {tr('Automatische Benachrichtigungs-Ereignisse')}
              </div>
              <label className="flex items-center gap-2.5 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={smtp.notify_welcome_user}
                  onChange={(e) => setSmtp({ ...smtp, notify_welcome_user: e.target.checked })}
                />
                {tr('Willkommens-E-Mail bei neuen Benutzern & Passwort-Resets sofort senden')}
              </label>
              <label className="flex items-center gap-2.5 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={smtp.notify_project_access}
                  onChange={(e) => setSmtp({ ...smtp, notify_project_access: e.target.checked })}
                />
                {tr('Info-Mail sofort senden, wenn einem Benutzer neue Projekte freigegeben werden (inkl. Download-Link)')}
              </label>
              <label className="flex items-center gap-2.5 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={smtp.notify_release_created}
                  onChange={(e) => setSmtp({ ...smtp, notify_release_created: e.target.checked })}
                />
                {tr('Offene Release-Entwürfe berücksichtigen (')}{(smtp.delivery_mode || 'digest') === 'digest' ? tr('in der Summary-Mail') : tr('sofort per Einzel-Mail')})
              </label>
              <label className="flex items-center gap-2.5 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={smtp.notify_deployment_result}
                  onChange={(e) => setSmtp({ ...smtp, notify_deployment_result: e.target.checked })}
                />
                {tr('Commits (Rollouts), Chocolatey-Pushes, Restores & Auto-Rollbacks berücksichtigen')}
              </label>
              <p className="pt-1 text-xs text-slate-400">
                {tr('Hinweis: Jeder aktive Benutzer erhält nur Änderungen zu Projekten, für die er mindestens Leserechte besitzt.')}
              </p>
            </div>

            <div className="flex justify-end pt-1">
              <button type="submit" disabled={savingSmtp} className="btn-primary">
                {savingSmtp ? tr('Speichere...') : tr('SMTP-Einstellungen speichern')}
              </button>
            </div>
          </form>

          <div className="card space-y-4 lg:col-span-4 h-fit">
            <h3 className="font-semibold text-white">{tr('Verbindung testen')}</h3>
            <p className="text-xs text-slate-400">
              {tr('Speichere zuerst links deine SMTP-Daten und sende anschliessend eine Test-E-Mail, um Relay, TLS und Absender-Adresse sofort zu prüfen.')}
            </p>
            <div>
              <label className="mb-1 block text-xs text-slate-300">{tr('Empfänger für Test-Mail')}</label>
              <input
                type="email"
                className="input"
                value={testEmail}
                onChange={(e) => setTestEmail(e.target.value)}
                placeholder={tr('deine.adresse@example.com')}
              />
            </div>
            <button
              type="button"
              onClick={sendSmtpTest}
              disabled={testingSmtp}
              className="btn-secondary w-full justify-center"
            >
              <Send className="h-4 w-4" /> {testingSmtp ? tr('Sende Test-Mail...') : tr('Test-E-Mail jetzt senden')}
            </button>

            <div className="border-t border-slate-800 pt-4 space-y-2.5">
              <h4 className="text-sm font-semibold text-white">{tr('Summary-Mail manuell auslösen')}</h4>
              <p className="text-xs text-slate-400">
                {tr('Sendet alle seit dem letzten Intervall aufgelaufenen Änderungen sofort als gebündelte Summary an die berechtigten Empfänger (wenn nichts offen ist, geht keine Mail raus).')}
              </p>
              {smtp.last_digest_sent_at && (
                <div className="rounded bg-slate-950/70 px-2.5 py-1.5 font-mono text-[11px] text-slate-400">
                  {tr('Letzter Stand:')} {fmtDate(smtp.last_digest_sent_at)}
                </div>
              )}
              <button
                type="button"
                onClick={sendDigestNow}
                disabled={sendingDigest || !smtp.enabled}
                className="btn-primary w-full justify-center"
              >
                <Send className="h-4 w-4" /> {sendingDigest ? tr('Prüfe & sende Summary...') : tr('Offene Summary jetzt senden')}
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === 'choco' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <form onSubmit={saveChocoSettings} className="card space-y-4 lg:col-span-8">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h2 className="font-semibold text-white">{tr('Chocolatey / NuGet-v2 Repository-Anbindung')}</h2>
                <p className="text-xs text-slate-400">
                  {tr('Baut .nupkg-Pakete nativ in')} {APP_NAME} {tr('(ohne externe choco.exe) und pusht sie per X-NuGet-ApiKey direkt ins interne RMM-Repository.')}
                </p>
              </div>
              <label className="inline-flex items-center gap-2 rounded-lg border border-orange-500/30 bg-orange-950/25 px-3 py-1.5 text-xs font-medium text-orange-200">
                <input
                  type="checkbox"
                  checked={choco.enabled}
                  onChange={(e) => setChoco({ ...choco, enabled: e.target.checked })}
                />
                {tr('Repo-Push aktiv')}
              </label>
            </div>

            <div>
              <label className="mb-1 block text-xs text-slate-300">{tr('Chocolatey Server / Feed-URL *')}</label>
              <input
                className="input font-mono"
                value={choco.repo_url}
                onChange={(e) => setChoco({ ...choco, repo_url: e.target.value })}
                placeholder="http://choco.example.com/chocolatey"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                {tr('Sperrt der Reverse Proxy Uploads von aussen, die interne Adresse des Feeds (z. B.')} <code className="font-mono">http://choco.example.com/chocolatey</code>{tr(') verwenden.')}
              </p>
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="text-xs text-slate-300">
                  {tr('Chocolatey Push API-Key (X-NuGet-ApiKey)')} {choco.has_api_key ? tr('• Verschlüsselt hinterlegt ✓') : '*'}
                </label>
                {choco.has_api_key && (
                  <label className="flex items-center gap-1.5 text-[11px] text-red-300">
                    <input
                      type="checkbox"
                      checked={chocoClearKey}
                      onChange={(e) => setChocoClearKey(e.target.checked)}
                    />
                    {tr('Gespeicherten API-Key löschen')}
                  </label>
                )}
              </div>
              <input
                type="password"
                className="input font-mono"
                value={chocoApiKey}
                disabled={chocoClearKey}
                onChange={(e) => setChocoApiKey(e.target.value)}
                placeholder={
                  choco.has_api_key
                    ? tr('Leer lassen, um den gespeicherten API-Key zu behalten')
                    : tr('chk_...-Key aus D:\\Tools\\chocolatey.server\\App_Data\\choco_push.key eintragen...')
                }
              />
            </div>

            <div className="space-y-2.5 rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 text-xs">
              <label className="flex items-center gap-2 text-slate-200">
                <input
                  type="checkbox"
                  checked={choco.auto_stamp_version}
                  onChange={(e) => setChoco({ ...choco, auto_stamp_version: e.target.checked })}
                />
                {tr('Release-Version automatisch in')} <code className="text-orange-300">&lt;version&gt;</code> {tr('der .nuspec stempeln (z. B. Release')} <code className="text-slate-300">v1.1.2</code> {tr('→ Paket')} <code className="text-emerald-300">1.1.2</code>)
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={choco.insecure_skip_verify}
                  onChange={(e) => setChoco({ ...choco, insecure_skip_verify: e.target.checked })}
                />
                {tr('Selbstsignierte / interne TLS-Zertifikate ohne öffentliche CA akzeptieren (InsecureSkipVerify)')}
              </label>
              {choco.insecure_skip_verify && (
                <p className="rounded border border-orange-500/30 bg-orange-950/30 px-2.5 py-1.5 text-[11px] text-orange-300">
                  {tr('⚠ Warnung: Deaktivierte TLS-Zertifikatsprüfung schwächt den Schutz des Chocolatey-API-Keys gegen Man-in-the-Middle-Angriffe.')}
                </p>
              )}
              <p className="pt-1 text-slate-400">
                {tr('Sicherheitshinweis: Der API-Key wird AES-256-GCM-verschlüsselt in')} {APP_NAME} {tr('gespeichert. Nur Benutzer mit Rolle')} <strong>releaser</strong> {tr('oder')} <strong>admin</strong> {tr('im jeweiligen Projekt dürfen einen Paket-Push nach')} {choco.repo_url || '–'} {tr('auslösen.')}
              </p>
            </div>

            <div className="flex justify-end pt-1">
              <button type="submit" disabled={savingChoco} className="btn-primary">
                {savingChoco ? tr('Speichere...') : tr('Chocolatey-Einstellungen speichern')}
              </button>
            </div>
          </form>

          <div className="card space-y-4 lg:col-span-4 h-fit">
            <h3 className="font-semibold text-white">{tr('Feed & Verbindung testen')}</h3>
            <p className="text-xs text-slate-400">
              {tr('Prüft vom Vault-Server aus direkt die interne Namensauflösung, TLS-Verbindung und OData-Erreichbarkeit von')} <span className="font-mono text-slate-200">{choco.repo_url || '–'}</span>.
            </p>
            <button
              type="button"
              onClick={testChocoFeed}
              disabled={testingChoco}
              className="btn-secondary w-full justify-center border-orange-500/40 text-orange-200 hover:bg-orange-500/15"
            >
              <Package className="h-4 w-4" /> {testingChoco ? tr('Prüfe Feed...') : tr('Verbindung zu Choco-Repo testen')}
            </button>
          </div>
        </div>
      )}

      {/* User Create/Edit Modal */}
      {showUserModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">
                {editingUser ? tr`Benutzer bearbeiten (@${editingUser.username})` : tr('Neuen Benutzer anlegen')}
              </h3>
              <button onClick={() => setShowUserModal(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={saveUser} className="space-y-3">
              {!editingUser && (
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Benutzername *')}</label>
                  <input className="input" value={uUsername} onChange={(e) => setUUsername(e.target.value)} required />
                </div>
              )}
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Anzeigename')}</label>
                <input className="input" value={uDisplay} onChange={(e) => setUDisplay(e.target.value)} placeholder={tr('z. B. Anna')} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('E-Mail-Adresse (für Einladungs- & Commit-Mails)')}</label>
                <input className="input" type="email" value={uEmail} onChange={(e) => setUEmail(e.target.value)} placeholder="name@example.com" />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">
                  {editingUser ? tr('Neues Passwort (leer lassen = unverändert)') : tr('Initial-Passwort (mind. 6 Zeichen) *')}
                </label>
                <input
                  type="password"
                  className="input"
                  value={uPassword}
                  onChange={(e) => setUPassword(e.target.value)}
                  required={!editingUser}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Globale Rolle')}</label>
                <select className="input" value={uRole} onChange={(e) => setURole(e.target.value as Role)}>
                  <option value="viewer">{tr('Nur Lesen (viewer)')}</option>
                  <option value="editor">{tr('Schreiben / Entwürfe (editor)')}</option>
                  <option value="releaser">{tr('Veröffentlichen & Restore (releaser)')}</option>
                  <option value="admin">Administrator (admin)</option>
                </select>
              </div>
              {uRole !== 'admin' && (
                <label className="flex items-center gap-2 pt-1 text-xs text-slate-300">
                  <input type="checkbox" checked={uRestrict} onChange={(e) => setURestrict(e.target.checked)} />
                  {tr('Zugriff strikt auf explizit freigegebene Projekte beschränken (empfohlen für Teammitglieder)')}
                </label>
              )}
              {editingUser && (
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input type="checkbox" checked={uActive} onChange={(e) => setUActive(e.target.checked)} />
                  {tr('Benutzerkonto aktiv')}
                </label>
              )}
              {uEmail && (!editingUser || uPassword.length > 0) && (
                <label className="flex items-center gap-2 rounded-lg border border-brand-500/30 bg-brand-950/30 px-3 py-2 text-xs text-brand-200">
                  <input type="checkbox" checked={uSendMail} onChange={(e) => setUSendMail(e.target.checked)} />
                  {tr('Zugangsdaten & Login-Link jetzt per E-Mail an')} {uEmail} {tr('senden')}
                </label>
              )}
              {err && <p className="text-sm text-red-400">{err}</p>}
              <div className="flex justify-end gap-2 pt-3">
                <button type="button" onClick={() => setShowUserModal(false)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button type="submit" className="btn-primary">
                  {tr('Speichern')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Per-Project Permissions Modal */}
      {permUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold text-white">{tr('Projekt-Berechtigungen für @')}{permUser.username}</h3>
                <p className="text-xs text-slate-400">
                  {tr('Globale Rolle:')} <strong>{permUser.role}</strong> •{' '}
                  {permUser.restrict_to_assigned_projects
                    ? tr('Sieht ausschliesslich explizit freigegebene Projekte')
                    : tr('Ohne Override gilt die globale Rolle')}
                </p>
              </div>
              <button onClick={() => setPermUser(null)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="max-h-96 space-y-2 overflow-y-auto py-2">
              {projects.map((p) => (
                <div key={p.id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                  <div>
                    <div className="text-sm font-medium text-white">{p.name}</div>
                    <div className="font-mono text-xs text-slate-500">/{p.slug}</div>
                  </div>
                  <select
                    className="input w-56"
                    value={permMap[p.id] || 'inherit'}
                    onChange={(e) => setPermMap({ ...permMap, [p.id]: e.target.value })}
                  >
                    <option value="inherit">
                      {tr('Standard (')}{permUser.restrict_to_assigned_projects ? tr('Kein Zugriff') : permUser.role})
                    </option>
                    <option value="none">{tr('Kein Zugriff (sperren)')}</option>
                    <option value="viewer">{tr('Nur Lesen & Download (viewer)')}</option>
                    <option value="editor">{tr('Entwürfe (editor)')}</option>
                    <option value="releaser">Commit & Restore (releaser)</option>
                  </select>
                </div>
              ))}
              {projects.length === 0 && <p className="text-sm text-slate-400">{tr('Noch keine Projekte vorhanden.')}</p>}
            </div>
            {permUser.email && (
              <label className="mt-3 flex items-center gap-2 rounded-lg border border-brand-500/30 bg-brand-950/30 px-3 py-2 text-xs text-brand-200">
                <input
                  type="checkbox"
                  checked={permSendInvite}
                  onChange={(e) => setPermSendInvite(e.target.checked)}
                />
                {tr('Bei neuen Freigaben Info-Mail inkl. Workspace-Download an')} {permUser.email} {tr('senden')}
              </label>
            )}
            <div className="mt-4 flex justify-end gap-2">
              <button onClick={() => setPermUser(null)} className="btn-secondary">
                {tr('Abbrechen')}
              </button>
              <button onClick={savePermissions} className="btn-primary">
                {tr('Berechtigungen speichern')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

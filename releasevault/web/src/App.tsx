import React, { useEffect, useMemo, useState } from 'react'
import {
  LayoutDashboard,
  Server,
  Users,
  ClipboardList,
  LogOut,
  KeyRound,
  Clock,
  ChevronRight,
  ChevronDown,
  Monitor,
  Radio,
  BookOpen,
  Download,
  X,
} from 'lucide-react'
import { apiFetch, withBase, stripBase, hasRole, MeResponse, SidebarOverviewResponse, SidebarProjectItem } from './api'
import { RoleBadge } from './components/Badges'
import { LoginPage } from './pages/LoginPage'
import { CATEGORIES, CategoryKey, DashboardPage, resolveCategoryKey } from './pages/DashboardPage'
import { ProjectDetailPage } from './pages/ProjectDetailPage'
import { AgentsPage } from './pages/AgentsPage'
import { UsersPage } from './pages/UsersPage'
import { AuditPage } from './pages/AuditPage'
import { HandbookPage } from './pages/HandbookPage'
import { APP_NAME, BRAND, LanguageButton, Logo, ThemeButton } from './brand'
import { tr, withLang } from './i18n'

function fmtRelativeShort(iso?: string): string {
  if (!iso) return ''
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000))
  if (diffSec < 45) return tr('gerade eben')
  const min = Math.floor(diffSec / 60)
  if (min < 60) return tr`vor ${min} Min.`
  const hrs = Math.floor(min / 60)
  if (hrs < 24) return tr`vor ${hrs} Std.`
  const days = Math.floor(hrs / 24)
  if (days < 7) return tr`vor ${days} Tg.`
  return new Date(iso).toLocaleDateString(tr('de-DE'), { day: '2-digit', month: '2-digit' })
}

function cleanActorLabel(actor: string): string {
  if (!actor) return 'System'
  if (actor.startsWith('Token: ')) return actor.slice(7) + ' (API)'
  const parenIdx = actor.indexOf(' (')
  return parenIdx > 0 ? actor.slice(0, parenIdx) : actor
}

export default function App() {
  const [me, setMe] = useState<MeResponse | null>(null)
  const [checked, setChecked] = useState(false)
  const [path, setPath] = useState(stripBase(window.location.pathname))

  // Live Sidebar state (Recent Edits, Collapsible Category Tree, Online Users & Tray Clients)
  const [sidebar, setSidebar] = useState<SidebarOverviewResponse>({
    projects: [],
    recent_edits: [],
    online_users: [],
    tray_clients: [],
  })
  // Categories collapsed by default for clean Quick Access
  const [openCats, setOpenCats] = useState<Record<string, boolean>>({})

  // Password change modal
  const [showPwModal, setShowPwModal] = useState(false)
  const [curPw, setCurPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [pwMsg, setPwMsg] = useState('')

  const navigate = (to: string) => {
    window.history.pushState({}, '', withBase(to))
    setPath(to.split('?')[0])
  }

  const loadMe = async () => {
    try {
      const res = await apiFetch<MeResponse>('/api/v1/auth/me')
      setMe(res)
      if (res.user?.must_change_password) {
        setShowPwModal(true)
      }
    } catch {
      setMe(null)
    } finally {
      setChecked(true)
    }
  }

  const loadSidebar = async () => {
    try {
      const res = await apiFetch<SidebarOverviewResponse>('/api/v1/sidebar')
      setSidebar({
        projects: res.projects || [],
        recent_edits: res.recent_edits || [],
        online_users: res.online_users || [],
        tray_clients: res.tray_clients || [],
      })
    } catch {
      // ignore transient network errors during background poll
    }
  }

  useEffect(() => {
    loadMe()
    const onPop = () => setPath(stripBase(window.location.pathname))
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  // Refresh sidebar on navigation + every 25s for live Online / Tray status
  useEffect(() => {
    if (!me || me.user?.must_change_password) return
    loadSidebar()
  }, [me?.actor_name, me?.user?.must_change_password, path])

  useEffect(() => {
    if (!me || me.user?.must_change_password) return
    const timer = window.setInterval(loadSidebar, 25000)
    return () => window.clearInterval(timer)
  }, [me?.actor_name, me?.user?.must_change_password])

  const groupedTree = useMemo(() => {
    const map: Record<CategoryKey, SidebarProjectItem[]> = {
      web: [],
      scripts: [],
      chocolatey: [],
      docker: [],
      dotnet: [],
      iis: [],
      config: [],
    }
    for (const p of sidebar.projects) {
      map[resolveCategoryKey(p.project_type)].push(p)
    }
    for (const key of Object.keys(map) as CategoryKey[]) {
      map[key].sort((a, b) => a.name.localeCompare(b.name, 'de', { sensitivity: 'base' }))
    }
    return CATEGORIES.map((cat) => ({
      cat,
      items: map[cat.key],
    })).filter((g) => g.items.length > 0)
  }, [sidebar.projects])

  const toggleCategory = (key: string) => {
    setOpenCats((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  const logout = async () => {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' })
    setMe(null)
    navigate('/')
  }

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwMsg('')
    try {
      await apiFetch('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify({ current_password: curPw, new_password: newPw }),
      })
      setShowPwModal(false)
      setCurPw('')
      setNewPw('')
      await loadMe()
    } catch (e: any) {
      setPwMsg(e.message)
    }
  }

  if (!checked) {
    return <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-400">{tr('Lade')} {APP_NAME}...</div>
  }

  if (!me) {
    return <LoginPage onSuccess={loadMe} />
  }

  const isAdmin = hasRole(me.global_role, 'admin')
  const projectMatch = path.match(/^\/projects\/([^/]+)$/)
  const activeProjectSlug = projectMatch ? decodeURIComponent(projectMatch[1]) : ''

  const navItems = [
    { to: '/', label: tr('Projekte & Übersicht'), icon: LayoutDashboard, show: true },
    { to: '/agents', label: 'Agents & Binaries', icon: Server, show: true },
    { to: '/users', label: tr('Benutzer, Tokens & Mail'), icon: Users, show: isAdmin },
    { to: '/audit', label: tr('Audit-Protokoll'), icon: ClipboardList, show: isAdmin },
  ]

  const trayConnections = sidebar.tray_clients.filter((c) => c.client_kind === 'tray' || c.online)

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="hidden w-72 shrink-0 flex-col border-r border-slate-800/80 bg-slate-900/50 md:sticky md:top-0 md:flex md:h-screen print:hidden">
        {/* Brand Header */}
        <div
          onClick={() => navigate('/')}
          className="flex cursor-pointer items-center gap-3 border-b border-slate-800/80 px-5 py-4"
        >
          <Logo className="h-9 w-9 shrink-0" />
          <div className="min-w-0">
            <div className="truncate font-bold tracking-tight text-white">{APP_NAME}</div>
            <div className="text-[11px] text-slate-400">{tr('Versionen, Diff & Rollback')}</div>
          </div>
        </div>

        {/* Scrollable Navigation + Quick Access + Live Control */}
        <div className="flex-1 overflow-y-auto px-3 py-3 space-y-5">
          {/* Primary Navigation */}
          <nav className="space-y-1">
            {navItems
              .filter((n) => n.show)
              .map((item) => {
                const Icon = item.icon
                const active = item.to === '/' ? path === '/' : path === item.to
                return (
                  <button
                    key={item.to}
                    onClick={() => navigate(item.to)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                      active
                        ? 'bg-brand-600/20 text-brand-300 ring-1 ring-brand-500/30'
                        : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                )
              })}
          </nav>

          {/* 1. Recently Edited Projects */}
          {sidebar.recent_edits.length > 0 && (
            <div className="border-t border-slate-800/70 pt-3.5">
              <div className="mb-2 flex items-center gap-1.5 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <Clock className="h-3.5 w-3.5 text-brand-400" />
                <span>{tr('Kürzlich bearbeitet')}</span>
              </div>
              <div className="space-y-1">
                {sidebar.recent_edits.slice(0, 5).map((item) => {
                  const isActive = activeProjectSlug === item.slug
                  return (
                    <button
                      key={item.project_id}
                      onClick={() => navigate(`/projects/${item.slug}`)}
                      className={`w-full rounded-lg px-2.5 py-1.5 text-left transition ${
                        isActive
                          ? 'bg-brand-600/20 text-white ring-1 ring-brand-500/35'
                          : 'hover:bg-slate-800/60 text-slate-300'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-medium text-slate-100">{item.name}</span>
                        {item.version_tag && (
                          <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-brand-300">
                            {item.version_tag}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 flex items-center justify-between gap-2 text-[10px] text-slate-400">
                        <span className="truncate">{tr('von')} {cleanActorLabel(item.edited_by)}</span>
                        <span className="shrink-0 text-slate-500">{fmtRelativeShort(item.edited_at)}</span>
                      </div>
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          {/* 2. Collapsible Category Hierarchy Tree (Quick Access, Alphabetical) */}
          {groupedTree.length > 0 && (
            <div className="border-t border-slate-800/70 pt-3.5">
              <div className="mb-2 flex items-center justify-between px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <span>Quick Access</span>
                <span className="rounded-full bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-300">
                  {sidebar.projects.length}
                </span>
              </div>
              <div className="space-y-0.5">
                {groupedTree.map(({ cat, items }) => {
                  const CatIcon = cat.icon
                  const isOpen = !!openCats[cat.key]
                  const hasActiveChild = items.some((p) => p.slug === activeProjectSlug)
                  return (
                    <div key={cat.key}>
                      <button
                        type="button"
                        onClick={() => toggleCategory(cat.key)}
                        className={`flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-xs font-medium transition ${
                          hasActiveChild && !isOpen
                            ? 'bg-brand-950/40 text-brand-200'
                            : 'text-slate-300 hover:bg-slate-800/60 hover:text-white'
                        }`}
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          {isOpen ? (
                            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                          )}
                          <CatIcon className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                          <span className="truncate">{cat.label}</span>
                        </span>
                        <span className="ml-2 shrink-0 rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          {items.length}
                        </span>
                      </button>

                      {isOpen && (
                        <div className="ml-3.5 mt-0.5 space-y-0.5 border-l border-slate-800 pl-2.5 py-0.5">
                          {items.map((proj) => {
                            const active = proj.slug === activeProjectSlug
                            return (
                              <button
                                key={proj.id}
                                type="button"
                                onClick={() => navigate(`/projects/${proj.slug}`)}
                                className={`flex w-full items-center justify-between gap-1.5 rounded-md px-2 py-1 text-left text-xs transition ${
                                  active
                                    ? 'bg-brand-600/25 font-semibold text-brand-200 ring-1 ring-brand-500/30'
                                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-100'
                                }`}
                                title={`/${proj.slug}${proj.latest_version ? ` (${proj.latest_version})` : ''}`}
                              >
                                <span className="truncate">{proj.name}</span>
                                {proj.active_version && (
                                  <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" title={`Live: ${proj.active_version}`} />
                                )}
                              </button>
                            )
                          })}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          {/* 3. Online Accounts & connected API clients (Control) */}
          <div className="border-t border-slate-800/70 pt-3.5 space-y-3">
            <div>
              <div className="mb-1.5 flex items-center justify-between px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <span className="flex items-center gap-1.5">
                  <Radio className="h-3.5 w-3.5 text-emerald-400" />
                  <span>Web Online</span>
                </span>
                <span className="font-mono text-[10px] text-emerald-300">{sidebar.online_users.length}</span>
              </div>
              <div className="space-y-1 px-1">
                {sidebar.online_users.length === 0 ? (
                  <div className="px-1.5 py-1 text-[11px] text-slate-500">{tr('Keine Web-Sitzung aktiv')}</div>
                ) : (
                  sidebar.online_users.map((u) => (
                    <div
                      key={u.user_id}
                      className="flex items-center justify-between gap-2 rounded-lg bg-slate-900/80 px-2 py-1.5 text-xs ring-1 ring-slate-800/80"
                      title={u.ip_address ? `@${u.username} • IP: ${u.ip_address}` : `@${u.username}`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.8)]" />
                        <span className="truncate font-medium text-slate-200">{u.display_name || u.username}</span>
                      </div>
                      <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">
                        {u.role}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <span className="flex items-center gap-1.5">
                  <Monitor className="h-3.5 w-3.5 text-sky-400" />
                  <span>{tr('API-Clients')}</span>
                </span>
                <span className="font-mono text-[10px] text-sky-300">
                  {trayConnections.filter((c) => c.online).length}/{trayConnections.length}
                </span>
              </div>
              <div className="space-y-1 px-1">
                {trayConnections.length === 0 ? (
                  <div className="px-1.5 py-1 text-[11px] text-slate-500">{tr('Noch kein Client verbunden')}</div>
                ) : (
                  trayConnections.map((c) => {
                    const hostLabel = c.client_host
                      ? c.client_user
                        ? `${c.client_host}\\${c.client_user}`
                        : c.client_host
                      : c.ip_address || tr('Windows-Client')
                    return (
                      <div
                        key={c.id}
                        className="rounded-lg bg-slate-900/80 px-2 py-1.5 text-xs ring-1 ring-slate-800/80"
                        title={`Token: ${c.token_name} (${c.token_role})${c.ip_address ? ` • IP: ${c.ip_address}` : ''}`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${
                                c.online
                                  ? 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.8)]'
                                  : 'bg-orange-400/70'
                              }`}
                            />
                            <span className="truncate font-medium text-slate-200">{c.token_name}</span>
                          </div>
                          <span className="shrink-0 text-[10px] text-slate-400">
                            {c.online ? 'online' : fmtRelativeShort(c.last_seen_at)}
                          </span>
                        </div>
                        <div className="mt-0.5 flex items-center justify-between gap-2 pl-3.5 font-mono text-[10px] text-slate-400">
                          <span className="truncate">{hostLabel}</span>
                          {c.client_version && <span className="shrink-0 text-slate-500">v{c.client_version}</span>}
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Handbook Quick-Access + User Profile & Logout */}
        <div className="border-t border-slate-800/80 p-4 space-y-3">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => navigate('/handbook')}
              className={`flex min-w-0 flex-1 items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium transition ${
                path === '/handbook'
                  ? 'bg-brand-600/25 text-brand-200 ring-1 ring-brand-500/40'
                  : 'bg-slate-800/70 text-slate-200 hover:bg-slate-800 hover:text-white ring-1 ring-slate-700/60'
              }`}
              title={tr('Benutzer-, Sicherheits- & Betriebshandbuch im Browser lesen')}
            >
              <BookOpen className="h-3.5 w-3.5 shrink-0 text-brand-400" />
              <span className="truncate">{tr('Handbuch & Security')}</span>
            </button>
            <a
              href={withBase(withLang('/api/v1/handbook/download'))}
              className="flex items-center justify-center rounded-lg bg-slate-800/70 shrink-0 px-2.5 py-2 text-xs text-slate-300 ring-1 ring-slate-700/60 transition hover:bg-slate-800 hover:text-white"
              title={tr('Handbuch direkt als Datei (Vault-Handbuch.md) herunterladen')}
            >
              <Download className="h-3.5 w-3.5" />
            </a>
            <LanguageButton className="flex shrink-0 items-center justify-center rounded-lg bg-slate-800/70 px-2 py-2 text-xs font-semibold text-slate-300 ring-1 ring-slate-700/60 transition hover:bg-slate-800 hover:text-white" />
            <ThemeButton className="flex shrink-0 items-center justify-center rounded-lg bg-slate-800/70 px-2.5 py-2 text-slate-300 ring-1 ring-slate-700/60 transition hover:bg-slate-800 hover:text-white" />
          </div>

          <div className="border-t border-slate-800/70 pt-2.5 space-y-1">
            <div className="truncate text-sm font-medium text-white">{me.user?.display_name || me.actor_name}</div>
            <RoleBadge role={me.global_role} />
          </div>
          {me.sso ? (
            <a href="/result.html" className="btn-secondary w-full py-1.5 text-xs">
              {tr('← Zurück zu')} {BRAND}
            </a>
          ) : (
            <div className="flex gap-2">
              <button onClick={() => setShowPwModal(true)} className="btn-secondary flex-1 py-1.5 text-xs">
                <KeyRound className="h-3.5 w-3.5" /> {tr('Passwort')}
              </button>
              <button onClick={logout} className="btn-secondary px-2.5 py-1.5 text-xs" title={tr('Abmelden')}>
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        {/* Mobile Header */}
        <header className="flex items-center justify-between border-b border-slate-800 bg-slate-900/70 px-4 py-3 md:hidden print:hidden">
          <button onClick={() => navigate('/')} className="flex items-center gap-2 font-bold text-white">
            <Logo className="h-6 w-6" /> {APP_NAME}
          </button>
          <div className="flex items-center gap-2">
            {navItems
              .filter((n) => n.show)
              .map((n) => {
                const Icon = n.icon
                return (
                  <button key={n.to} onClick={() => navigate(n.to)} className="rounded-lg p-2 text-slate-300 hover:bg-slate-800">
                    <Icon className="h-4 w-4" />
                  </button>
                )
              })}
            <button onClick={() => navigate('/handbook')} className="rounded-lg p-2 text-brand-300 hover:bg-slate-800" title={tr('Handbuch')}>
              <BookOpen className="h-4 w-4" />
            </button>
            <LanguageButton className="rounded-lg p-2 text-xs font-semibold text-slate-300 hover:bg-slate-800" />
            <ThemeButton className="rounded-lg p-2 text-slate-300 hover:bg-slate-800" />
            {!me.sso && (
              <button onClick={logout} className="rounded-lg p-2 text-slate-400 hover:bg-slate-800">
                <LogOut className="h-4 w-4" />
              </button>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-5 md:p-8">
          {isAdmin && me.using_fallback_key_file && (
            <div className="mb-5 rounded-xl border border-orange-500/35 bg-orange-950/30 px-4 py-3 text-xs text-orange-200">
              <strong>{tr('Sicherheitshinweis (Master-Key):')}</strong> {tr('Der AES-256-Schlüssel liegt aktuell als')}{' '}
              <code className="rounded bg-slate-900 px-1 py-0.5 font-mono text-orange-100">/data/.master.key</code> {tr('im Daten-Volume. Hinterlege ihn extern als')} <code className="rounded bg-slate-900 px-1 py-0.5 font-mono text-orange-100">RV_SECRET_KEY</code> in{' '}
              <code className="rounded bg-slate-900 px-1 py-0.5 font-mono text-orange-100">/opt/releasevault/.env</code>{tr(', damit Volume-Backups nicht Daten und Schlüssel gemeinsam enthalten.')}
            </div>
          )}
          {projectMatch ? (
            <ProjectDetailPage slug={activeProjectSlug} me={me} navigate={navigate} />
          ) : path === '/handbook' ? (
            <HandbookPage />
          ) : path === '/agents' ? (
            <AgentsPage me={me} />
          ) : path === '/users' && isAdmin ? (
            <UsersPage />
          ) : path === '/audit' && isAdmin ? (
            <AuditPage />
          ) : (
            <DashboardPage me={me} navigate={navigate} />
          )}
        </main>

        <footer className="mx-auto w-full max-w-7xl border-t border-slate-900 px-5 py-4 text-xs text-slate-500 md:px-8 print:hidden">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>{APP_NAME}</span>
            <div className="flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => navigate('/handbook')}
                className="inline-flex items-center gap-1.5 text-slate-400 hover:text-brand-300 transition"
              >
                <BookOpen className="h-3.5 w-3.5" /> {tr('Benutzer- & Sicherheitshandbuch')}
              </button>
              <a
                href={withBase(withLang('/api/v1/handbook/download'))}
                className="inline-flex items-center gap-1.5 text-slate-400 hover:text-brand-300 transition"
              >
                <Download className="h-3.5 w-3.5" /> {tr('Handbuch (.md) laden')}
              </a>
            </div>
          </div>
        </footer>
      </div>

      {/* Own Password Modal */}
      {(showPwModal || me.user?.must_change_password) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="font-semibold text-white">
                {me.user?.must_change_password ? tr('Initiales Passwort ändern (Pflicht)') : tr('Eigenes Passwort ändern')}
              </h3>
              {!me.user?.must_change_password && (
                <button onClick={() => setShowPwModal(false)} className="text-slate-400 hover:text-white">
                  <X className="h-5 w-5" />
                </button>
              )}
            </div>
            {me.user?.must_change_password && (
              <p className="mb-3 rounded-lg border border-orange-500/30 bg-orange-950/30 p-2.5 text-xs text-orange-200">
                {tr('Aus Sicherheitsgründen muss das automatisch erzeugte Initial-Passwort vor der ersten Nutzung geändert werden.')}
              </p>
            )}
            <form onSubmit={changePassword} className="space-y-3">
              <input
                type="password"
                className="input"
                placeholder={tr('Aktuelles Passwort')}
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                required
              />
              <input
                type="password"
                className="input"
                placeholder={tr('Neues Passwort (mind. 6 Zeichen)')}
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                required
              />
              {pwMsg && <p className="text-xs text-red-400">{pwMsg}</p>}
              <div className="flex justify-end gap-2 pt-2">
                {!me.user?.must_change_password && (
                  <button type="button" onClick={() => setShowPwModal(false)} className="btn-secondary">
                    {tr('Abbrechen')}
                  </button>
                )}
                <button type="submit" className="btn-primary">
                  {tr('Ändern')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

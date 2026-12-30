import React, { useEffect, useMemo, useState } from 'react'
import {
  FolderGit2,
  Plus,
  Server,
  Activity,
  ArrowRight,
  RotateCcw,
  Rocket,
  Search,
  Globe,
  Terminal,
  Box,
  Cpu,
  FileText,
  Package,
  Download,
  Zap,
  X,
} from 'lucide-react'
import { apiFetch, Agent, Deployment, fmtDate, hasRole, MeResponse, Project } from '../api'
import { RoleBadge, StatusBadge } from '../components/Badges'
import { tr } from '../i18n'

export type CategoryKey = 'web' | 'scripts' | 'chocolatey' | 'docker' | 'dotnet' | 'iis' | 'config'

export interface CategoryDef {
  key: CategoryKey
  label: string
  subtitle: string
  icon: React.ComponentType<{ className?: string }>
  badgeClass: string
  headerBorderClass: string
  iconWrapClass: string
}

export const CATEGORIES: CategoryDef[] = [
  {
    key: 'web',
    label: 'Web',
    subtitle: tr('Webseiten, PHP-/Node-/Python-Webapps & Portale'),
    icon: Globe,
    badgeClass: 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30',
    headerBorderClass: 'border-sky-500/30',
    iconWrapClass: 'bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30',
  },
  {
    key: 'scripts',
    label: 'Scripts',
    subtitle: tr('PowerShell-, Bash- & Automatisierungsskripte'),
    icon: Terminal,
    badgeClass: 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30',
    headerBorderClass: 'border-emerald-500/30',
    iconWrapClass: 'bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30',
  },
  {
    key: 'chocolatey',
    label: 'Chocolatey',
    subtitle: tr('Software-Paketierungen (.nuspec / .nupkg), Installer & RMM-Upgrades'),
    icon: Package,
    badgeClass: 'bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/30',
    headerBorderClass: 'border-orange-500/30',
    iconWrapClass: 'bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/30',
  },
  {
    key: 'docker',
    label: 'Docker',
    subtitle: tr('Container-Stacks & Docker-Compose-Applikationen'),
    icon: Box,
    badgeClass: 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30',
    headerBorderClass: 'border-cyan-500/30',
    iconWrapClass: 'bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30',
  },
  {
    key: 'dotnet',
    label: 'DOTNET',
    subtitle: tr('.NET / C# Dienste, Clients & Native Apps'),
    icon: Cpu,
    badgeClass: 'bg-violet-500/15 text-violet-300 ring-1 ring-violet-500/30',
    headerBorderClass: 'border-violet-500/30',
    iconWrapClass: 'bg-violet-500/15 text-violet-400 ring-1 ring-violet-500/30',
  },
  {
    key: 'iis',
    label: 'IIS',
    subtitle: tr('Windows Server IIS Webroots & ASP.NET Endpunkte'),
    icon: Server,
    badgeClass: 'bg-brand-500/15 text-brand-300 ring-1 ring-brand-500/30',
    headerBorderClass: 'border-brand-500/30',
    iconWrapClass: 'bg-brand-500/15 text-brand-400 ring-1 ring-brand-500/30',
  },
  {
    key: 'config',
    label: tr('Config & Doku'),
    subtitle: tr('Systemkonfigurationen, Templates & Betriebsdokumentation'),
    icon: FileText,
    badgeClass: 'bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/30',
    headerBorderClass: 'border-orange-500/30',
    iconWrapClass: 'bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/30',
  },
]

export function resolveCategoryKey(projectType?: string): CategoryKey {
  const t = (projectType || '').trim().toLowerCase()
  switch (t) {
    case 'web':
    case 'php':
    case 'node':
    case 'python':
      return 'web'
    case 'scripts':
    case 'script':
      return 'scripts'
    case 'chocolatey':
    case 'choco':
    case 'nupkg':
      return 'chocolatey'
    case 'docker':
      return 'docker'
    case 'dotnet':
    case 'csharp':
      return 'dotnet'
    case 'iis':
      return 'iis'
    default:
      return 'config'
  }
}

export function DashboardPage({
  me,
  navigate,
}: {
  me: MeResponse
  navigate: (path: string) => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [agents, setAgents] = useState<Agent[]>([])
  const [deployments, setDeployments] = useState<Deployment[]>([])
  const [loading, setLoading] = useState(true)
  const [showCreate, setShowCreate] = useState(false)

  // Search & Category filter state
  const [searchQuery, setSearchQuery] = useState('')
  const [activeCategory, setActiveCategory] = useState<'all' | CategoryKey>('all')

  // Create Project Modal state
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [description, setDescription] = useState('')
  const [projectType, setProjectType] = useState('web')
  const [gitRepoURL, setGitRepoURL] = useState('')
  const [gitBranch, setGitBranch] = useState('main')
  const [gitToken, setGitToken] = useState('')
  const [err, setErr] = useState('')

  const load = async () => {
    setLoading(true)
    try {
      const data = await apiFetch<{
        projects: Project[]
        agents: Agent[]
        recent_deployments: Deployment[]
      }>('/api/v1/dashboard')
      setProjects(data.projects || [])
      setAgents(data.agents || [])
      setDeployments(data.recent_deployments || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const createProject = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    try {
      const res = await apiFetch<{ project: Project }>('/api/v1/projects', {
        method: 'POST',
        body: JSON.stringify({
          name,
          slug,
          description,
          project_type: projectType,
          git_repo_url: gitRepoURL,
          git_branch: gitBranch,
          git_token: gitToken,
        }),
      })
      setShowCreate(false)
      navigate(`/projects/${res.project.slug}`)
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const onlineAgents = agents.filter((a) => a.online).length

  // Count per category (over search-matched projects when searching, or total when empty)
  const searchMatchedProjects = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    if (!q) return projects
    return projects.filter((p) => {
      const cat = CATEGORIES.find((c) => c.key === resolveCategoryKey(p.project_type))
      return (
        p.name.toLowerCase().includes(q) ||
        p.slug.toLowerCase().includes(q) ||
        (p.description || '').toLowerCase().includes(q) ||
        (p.project_type || '').toLowerCase().includes(q) ||
        (cat?.label.toLowerCase().includes(q) ?? false)
      )
    })
  }, [projects, searchQuery])

  const categoryCounts = useMemo(() => {
    const counts: Record<CategoryKey, number> = {
      web: 0,
      scripts: 0,
      chocolatey: 0,
      docker: 0,
      dotnet: 0,
      iis: 0,
      config: 0,
    }
    for (const p of searchMatchedProjects) {
      counts[resolveCategoryKey(p.project_type)]++
    }
    return counts
  }, [searchMatchedProjects])

  const groupedSections = useMemo(() => {
    return CATEGORIES.filter((cat) => activeCategory === 'all' || activeCategory === cat.key)
      .map((cat) => ({
        cat,
        items: searchMatchedProjects.filter((p) => resolveCategoryKey(p.project_type) === cat.key),
      }))
      .filter((sec) => sec.items.length > 0)
  }, [searchMatchedProjects, activeCategory])

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">{tr('Übersicht')}</h1>
          <p className="text-sm text-slate-400">
            {tr('Projekte nach Kategorien, versionierte Stände, Zielsystem-Agents und letzte Rollouts')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {hasRole(me.global_role, 'editor') && (
            <button onClick={() => setShowCreate(true)} className="btn-primary">
              <Plus className="h-4 w-4" /> {tr('Neues Projekt')}
            </button>
          )}
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="card flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{tr('Projekte')}</p>
            <p className="mt-1 text-3xl font-bold text-white">{projects.length}</p>
          </div>
          <FolderGit2 className="h-8 w-8 text-brand-400/80" />
        </div>
        <div className="card flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{tr('Agents Online')}</p>
            <p className="mt-1 text-3xl font-bold text-white">
              <span className="text-emerald-400">{onlineAgents}</span>
              <span className="text-lg text-slate-500"> / {agents.length}</span>
            </p>
          </div>
          <Server className="h-8 w-8 text-emerald-400/80" />
        </div>
        <div className="card flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{tr('Letzte Aktionen')}</p>
            <p className="mt-1 text-3xl font-bold text-white">{deployments.length}</p>
          </div>
          <Activity className="h-8 w-8 text-sky-400/80" />
        </div>
      </div>

      {/* Search & Category Filter Bar */}
      {!loading && projects.length > 0 && (
        <div className="card space-y-3 p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            {/* Search Input */}
            <div className="relative flex-1 max-w-xl">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={tr('Projekte durchsuchen (Name, /slug, Beschreibung, Kategorie)...')}
                className="input pl-9 pr-9"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                  title={tr('Suche zurücksetzen')}
                >
                  <X className="h-4 w-4" />
                </button>
              )}
            </div>

            {/* Category Filter Pills */}
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setActiveCategory('all')}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  activeCategory === 'all'
                    ? 'bg-brand-600 text-onaccent shadow-sm'
                    : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                {tr('Alle')}
                <span className="rounded-full bg-slate-500/25 px-1.5 py-0.2 text-[11px]">{searchMatchedProjects.length}</span>
              </button>

              {CATEGORIES.map((cat) => {
                // Always display the 5 requested core categories (Web, Scripts, Docker, DOTNET, IIS);
                // show 'config' pill whenever at least one config project exists.
                if (cat.key === 'config' && categoryCounts.config === 0 && activeCategory !== 'config') {
                  return null
                }
                const Icon = cat.icon
                const count = categoryCounts[cat.key]
                const isSelected = activeCategory === cat.key
                return (
                  <button
                    key={cat.key}
                    type="button"
                    onClick={() => setActiveCategory(isSelected ? 'all' : cat.key)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                      isSelected
                        ? 'bg-brand-600 text-onaccent shadow-sm'
                        : count === 0
                          ? 'bg-slate-900/60 text-slate-500 hover:bg-slate-800/70 hover:text-slate-300'
                          : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800 hover:text-white'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {cat.label}
                    <span className="rounded-full bg-slate-500/25 px-1.5 py-0.2 text-[11px]">{count}</span>
                  </button>
                )
              })}
            </div>
          </div>
        </div>
      )}

      {/* Categorized Projects Sections */}
      <div className="space-y-7">
        {loading ? (
          <div className="card text-sm text-slate-400">{tr('Lade Projekte...')}</div>
        ) : projects.length === 0 ? (
          <div className="card py-12 text-center">
            <FolderGit2 className="mx-auto mb-3 h-10 w-10 text-slate-600" />
            <p className="text-slate-300">{tr('Noch keine Projekte vorhanden.')}</p>
            {hasRole(me.global_role, 'editor') && (
              <button onClick={() => setShowCreate(true)} className="btn-primary mt-4">
                <Plus className="h-4 w-4" /> {tr('Erstes Projekt anlegen')}
              </button>
            )}
          </div>
        ) : groupedSections.length === 0 ? (
          <div className="card py-10 text-center">
            <Search className="mx-auto mb-2.5 h-8 w-8 text-slate-600" />
            <p className="text-sm text-slate-300">{tr('Keine Projekte für den aktuellen Suchbegriff oder Filter gefunden.')}</p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('')
                setActiveCategory('all')
              }}
              className="btn-secondary mt-3 text-xs"
            >
              {tr('Filter zurücksetzen')}
            </button>
          </div>
        ) : (
          groupedSections.map(({ cat, items }) => {
            const Icon = cat.icon
            return (
              <section key={cat.key} className="space-y-3">
                <div className={`flex items-center justify-between border-b pb-2.5 ${cat.headerBorderClass}`}>
                  <div className="flex items-center gap-3">
                    <div className={`flex h-8 w-8 items-center justify-center rounded-lg ${cat.iconWrapClass}`}>
                      <Icon className="h-4 w-4" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="text-base font-bold tracking-tight text-white">{cat.label}</h2>
                        <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${cat.badgeClass}`}>
                          {items.length}
                        </span>
                      </div>
                      <p className="text-xs text-slate-400">{cat.subtitle}</p>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                  {items.map((p) => (
                    <div
                      key={p.id}
                      onClick={() => navigate(`/projects/${p.slug}`)}
                      className="card group flex flex-col justify-between cursor-pointer transition hover:border-brand-500/60 hover:bg-slate-900"
                    >
                      <div>
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="font-semibold text-white group-hover:text-brand-300">{p.name}</h3>
                              <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${cat.badgeClass}`}>
                                {cat.label}
                              </span>
                            </div>
                            <p className="mt-0.5 font-mono text-xs text-slate-500">/{p.slug}</p>
                          </div>
                          <RoleBadge role={p.effective_role} />
                        </div>
                        {p.description && <p className="mt-2 line-clamp-2 text-sm text-slate-400">{p.description}</p>}
                      </div>

                      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3 text-xs text-slate-400">
                        <div className="flex items-center gap-3">
                          <span>
                            {tr('Aktiv:')} <strong className="text-emerald-400">{p.active_version || '–'}</strong>
                          </span>
                          <span>
                            {tr('Neueste:')} <strong className="text-slate-200">{p.latest_version || '–'}</strong>
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="inline-flex items-center gap-1 text-brand-400 transition group-hover:translate-x-0.5">
                            {p.release_count || 0} {tr('Versionen')} <ArrowRight className="h-3.5 w-3.5" />
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )
          })
        )}
      </div>

      {/* Recent Deployments */}
      {deployments.length > 0 && (
        <div className="card">
          <h2 className="mb-3 text-lg font-semibold text-white">{tr('Letzte Commits & Restores')}</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-3">{tr('Aktion')}</th>
                  <th className="py-2 pr-3">{tr('Projekt / Ziel')}</th>
                  <th className="py-2 pr-3">Version</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">{tr('Ausgelöst von')}</th>
                  <th className="py-2">{tr('Zeitpunkt')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {deployments.slice(0, 10).map((d) => (
                  <tr
                    key={d.id}
                    onClick={() => navigate(`/projects/${d.project_slug}`)}
                    className="cursor-pointer hover:bg-slate-800/40"
                  >
                    <td className="py-2.5 pr-3">
                      {d.action === 'restore' ? (
                        <span className="inline-flex items-center gap-1 text-orange-300">
                          <RotateCcw className="h-3.5 w-3.5" /> Restore
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-brand-300">
                          <Rocket className="h-3.5 w-3.5" /> Commit
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className="font-medium text-white">{d.project_slug}</span>
                      <span className="text-slate-500"> → {d.target_name}</span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-xs text-slate-200">{d.version_tag}</td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={d.status} />
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{d.triggered_by_name}</td>
                    <td className="py-2.5 text-xs text-slate-400">{fmtDate(d.started_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create Project Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">{tr('Neues Projekt anlegen')}</h3>
              <button onClick={() => setShowCreate(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={createProject} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Projektname *')}</label>
                  <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder={tr('z. B. Firmen-Webseite')} required />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Slug (optional)</label>
                  <input className="input font-mono" value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="firmen-webseite" />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Kategorie *')}</label>
                <select className="input" value={projectType} onChange={(e) => setProjectType(e.target.value)}>
                  <option value="web">{tr('Web (Webseite / PHP / Node / Python)')}</option>
                  <option value="scripts">{tr('Scripts (PowerShell / Bash / Automatisierung)')}</option>
                  <option value="chocolatey">{tr('Chocolatey (Software-Paketierung & Repo-Push)')}</option>
                  <option value="docker">Docker (Container / Docker Compose)</option>
                  <option value="dotnet">{tr('DOTNET (.NET / C# / Native App)')}</option>
                  <option value="iis">{tr('IIS (Windows Server / ASP.NET Webroot)')}</option>
                  <option value="config">{tr('Config & Doku (Server-Konfigs / Dokumentation)')}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Beschreibung')}</label>
                <textarea className="input" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} placeholder={tr('Worum geht es in diesem Projekt?')} />
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2.5">
                <p className="text-xs font-medium text-slate-400">{tr('Optionale Git-Anbindung (für direkten Snapshot-Import)')}</p>
                <input className="input" value={gitRepoURL} onChange={(e) => setGitRepoURL(e.target.value)} placeholder="https://github.com/org/repo.git" />
                <div className="grid grid-cols-2 gap-2">
                  <input className="input" value={gitBranch} onChange={(e) => setGitBranch(e.target.value)} placeholder="main" />
                  <input type="password" className="input" value={gitToken} onChange={(e) => setGitToken(e.target.value)} placeholder="Git Token (optional)" />
                </div>
              </div>
              {err && <div className="text-sm text-red-400">{err}</div>}
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button type="submit" className="btn-primary">
                  {tr('Projekt erstellen')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

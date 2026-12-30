import React, { useEffect, useState } from 'react'
import {
  ArrowLeft,
  Upload,
  GitBranch,
  Rocket,
  RotateCcw,
  FileDiff as FileDiffIcon,
  Server,
  History,
  Bot,
  Edit3,
  Check,
  Copy,
  Trash2,
  Plus,
  Terminal,
  Download,
  ShieldAlert,
  FolderOpen,
  Package,
  Zap,
  X,
} from 'lucide-react'
import { packBrowserDirectoryToTarGz } from '../browserPackager'
import { withBase,
  Agent,
  apiFetch,
  ChocoReleaseInfo,
  Deployment,
  FileDiff,
  fmtBytes,
  fmtDate,
  hasRole,
  ManifestDiff,
  MeResponse,
  Project,
  Release,
  Target,
} from '../api'
import { LiveLogModal, RoleBadge, StatusBadge } from '../components/Badges'
import { APP_NAME } from '../brand'
import { tr, withLang } from '../i18n'

export function ProjectDetailPage({
  slug,
  me,
  navigate,
}: {
  slug: string
  me: MeResponse
  navigate: (path: string) => void
}) {
  const [project, setProject] = useState<Project | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [releases, setReleases] = useState<Release[]>([])
  const [deployments, setDeployments] = useState<Deployment[]>([])
  const [agents, setAgents] = useState<Agent[]>([])
  const [protectedReleaseIds, setProtectedReleaseIds] = useState<string[]>([])
  const [publicURL, setPublicURL] = useState(me.public_url)
  const [tab, setTab] = useState<'releases' | 'diff' | 'targets' | 'history' | 'ai'>('releases')
  const [selectedRelId, setSelectedRelId] = useState<string>('')
  const [activeLogDepId, setActiveLogDepId] = useState<string>('')
  const [err, setErr] = useState('')
  const [infoMsg, setInfoMsg] = useState('')
  const [pruneKeep, setPruneKeep] = useState(10)
  const [pruning, setPruning] = useState(false)

  // Change note inline edit
  const [editingNote, setEditingNote] = useState(false)
  const [noteSummary, setNoteSummary] = useState('')
  const [noteBody, setNoteBody] = useState('')

  // Upload Draft Modal
  const [showUpload, setShowUpload] = useState(false)
  const [uploadMode, setUploadMode] = useState<'folder' | 'archive'>('folder')
  const [packingFolder, setPackingFolder] = useState(false)
  const [packedSummary, setPackedSummary] = useState('')
  const [upVersion, setUpVersion] = useState('')
  const [upSummary, setUpSummary] = useState('')
  const [upNote, setUpNote] = useState('')
  const [upFile, setUpFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)

  // Commit / Restore Modal
  const [deployModal, setDeployModal] = useState<{ action: 'deploy' | 'restore'; release: Release } | null>(null)
  const [chosenTargetId, setChosenTargetId] = useState('')
  const [deployReason, setDeployReason] = useState('')
  const [triggering, setTriggering] = useState(false)

  // Diff Tab
  const [diffFromId, setDiffFromId] = useState('')
  const [diffToId, setDiffToId] = useState('')
  const [manifestDiff, setManifestDiff] = useState<ManifestDiff | null>(null)
  const [selectedFileDiff, setSelectedFileDiff] = useState<FileDiff | null>(null)

  // Target Modal
  const [showTargetModal, setShowTargetModal] = useState(false)
  const [editingTarget, setEditingTarget] = useState<Target | null>(null)
  const [tForm, setTForm] = useState({
    name: '',
    environment: 'production',
    connection_type: 'agent' as 'agent' | 'ssh',
    agent_id: '',
    ssh_host: '',
    ssh_port: 22,
    ssh_user: 'root',
    ssh_auth_type: 'key' as 'key' | 'password',
    ssh_secret: '',
    ssh_host_fingerprint: '',
    strategy: 'symlink' as 'symlink' | 'mirror_snapshot' | 'docker_compose',
    deploy_root: '/var/www/app',
    shared_paths: '.env, uploads/',
    protected_paths: '.env, web.config',
    pre_switch_cmd: '',
    post_switch_cmd: '',
    healthcheck_type: 'none' as 'none' | 'http' | 'tcp' | 'command',
    healthcheck_target: '',
    healthcheck_timeout: 15,
    healthcheck_retries: 3,
    healthcheck_insecure_tls: false,
    auto_rollback: true,
    require_web_2fa: false,
    keep_releases: 10,
    compose_file: 'docker-compose.yml',
  })

  const [copied, setCopied] = useState('')
  const [gitImporting, setGitImporting] = useState(false)

  // Edit Project Metadata / Category Modal
  const [showEditProject, setShowEditProject] = useState(false)
  const [epName, setEpName] = useState('')
  const [epType, setEpType] = useState('web')
  const [epDesc, setEpDesc] = useState('')
  const [epGitURL, setEpGitURL] = useState('')
  const [epGitBranch, setEpGitBranch] = useState('main')
  const [epGitToken, setEpGitToken] = useState('')
  const [savingProject, setSavingProject] = useState(false)

  // Chocolatey .nupkg Inspection & 1-Click Repo Push state
  const [chocoInfo, setChocoInfo] = useState<ChocoReleaseInfo | null>(null)
  const [chocoVersionInput, setChocoVersionInput] = useState('')
  const [pushingChoco, setPushingChoco] = useState(false)

  const load = async () => {
    try {
      const [res, agRes] = await Promise.all([
        apiFetch<{
          project: Project
          targets: Target[]
          releases: Release[]
          deployments: Deployment[]
          protected_release_ids?: string[]
          public_url: string
        }>(`/api/v1/projects/${slug}`),
        apiFetch<{ agents: Agent[] }>('/api/v1/agents'),
      ])
      setProject(res.project)
      setTargets(res.targets || [])
      setReleases(res.releases || [])
      setDeployments(res.deployments || [])
      setProtectedReleaseIds(res.protected_release_ids || [])
      setAgents(agRes.agents || [])
      if (res.public_url) setPublicURL(res.public_url)

      const qsRel = new URLSearchParams(window.location.search).get('release')
      if (res.releases?.length) {
        const stillExists = selectedRelId && res.releases.some((r) => r.id === selectedRelId)
        if (!stillExists) {
          setSelectedRelId(qsRel || res.releases[0].id)
        }
      } else {
        setSelectedRelId('')
      }
      if (!diffToId && res.releases?.length) {
        setDiffToId(res.releases[0].id)
        if (res.releases.length > 1) setDiffFromId(res.releases[1].id)
      }
    } catch (e: any) {
      setErr(e.message)
    }
  }

  useEffect(() => {
    load()
  }, [slug])

  const selectedRelease = releases.find((r) => r.id === selectedRelId) || releases[0]

  useEffect(() => {
    if (selectedRelease) {
      setNoteSummary(selectedRelease.change_summary)
      setNoteBody(selectedRelease.change_note)
      setEditingNote(false)
      if (selectedRelease.status !== 'archived') {
        apiFetch<ChocoReleaseInfo>(`/api/v1/releases/${selectedRelease.id}/choco-info`)
          .then((info) => {
            setChocoInfo(info)
            setChocoVersionInput(info.suggested_version || info.metadata?.version || '')
          })
          .catch(() => setChocoInfo(null))
      } else {
        setChocoInfo(null)
      }
    } else {
      setChocoInfo(null)
    }
  }, [selectedRelease?.id, selectedRelease?.status])

  useEffect(() => {
    if (tab === 'diff' && diffToId && project) {
      setSelectedFileDiff(null)
      const q = new URLSearchParams({ to: diffToId })
      if (diffFromId) q.set('from', diffFromId)
      apiFetch<{ diff: ManifestDiff }>(`/api/v1/projects/${slug}/diff?${q.toString()}`)
        .then((res) => setManifestDiff(res.diff))
        .catch(() => {})
    }
  }, [tab, diffFromId, diffToId, project?.id])

  const loadFileDiff = async (filePath: string) => {
    setErr('')
    try {
      const q = new URLSearchParams({ to: diffToId, file: filePath })
      if (diffFromId) q.set('from', diffFromId)
      const res = await apiFetch<{ file_diff: FileDiff }>(`/api/v1/projects/${slug}/diff?${q.toString()}`)
      setSelectedFileDiff(res.file_diff)
    } catch (e: any) {
      setSelectedFileDiff(null)
      setErr(e.message)
    }
  }

  if (err && !project) {
    return (
      <div className="card space-y-3">
        <p className="text-red-400">{err}</p>
        <button onClick={() => navigate('/')} className="btn-secondary">
          <ArrowLeft className="h-4 w-4" /> {tr('Zurück')}
        </button>
      </div>
    )
  }
  if (!project) return <div className="text-sm text-slate-400">{tr('Lade Projekt...')}</div>

  const canWrite = hasRole(project.effective_role, 'editor')
  const canRelease = hasRole(project.effective_role, 'releaser')
  const canManageTargets = hasRole(project.effective_role, 'admin')
  const isAdmin = hasRole(me.global_role, 'admin')

  const saveChangeNote = async () => {
    if (!selectedRelease) return
    await apiFetch(`/api/v1/releases/${selectedRelease.id}`, {
      method: 'PUT',
      body: JSON.stringify({ change_summary: noteSummary, change_note: noteBody }),
    })
    setEditingNote(false)
    load()
  }

  const onSelectBrowserFolder = async (files: FileList | null) => {
    if (!files || files.length === 0) {
      setUpFile(null)
      setPackedSummary('')
      return
    }
    setPackingFolder(true)
    setErr('')
    setPackedSummary(tr('Scanne Ordner, prüfe .releasevaultignore & packe Archiv im Browser...'))
    try {
      const res = await packBrowserDirectoryToTarGz(files)
      if (res.detectedProjectSlug && res.detectedProjectSlug !== project.slug) {
        throw new Error(
          tr`Achtung: Dieser Ordner gehört laut .releasevault.json zum Projekt "${res.detectedProjectSlug}" (aktuelles Projekt: "${project.slug}")!`,
        )
      }
      setUpFile(res.archiveFile)
      setPackedSummary(tr`✓ ${res.totalFiles} Dateien geprüft & gepackt (${fmtBytes(res.totalBytes)})`)
    } catch (e: any) {
      setUpFile(null)
      setPackedSummary('')
      setErr(e.message)
    } finally {
      setPackingFolder(false)
    }
  }

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!upFile) return
    setUploading(true)
    setErr('')
    try {
      const fd = new FormData()
      fd.append('archive', upFile)
      fd.append('version_tag', upVersion)
      fd.append('change_summary', upSummary)
      fd.append('change_note', upNote)
      fd.append('source_type', 'upload')
      const res = await apiFetch<{ release: Release }>(`/api/v1/projects/${slug}/releases`, {
        method: 'POST',
        body: fd,
      })
      setShowUpload(false)
      setUpVersion('')
      setUpSummary('')
      setUpNote('')
      setUpFile(null)
      setPackedSummary('')
      setSelectedRelId(res.release.id)
      load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setUploading(false)
    }
  }

  const handleGitImport = async () => {
    setGitImporting(true)
    setErr('')
    try {
      const res = await apiFetch<{ release: Release }>(`/api/v1/projects/${slug}/releases/git-import`, {
        method: 'POST',
        body: JSON.stringify({}),
      })
      setSelectedRelId(res.release.id)
      load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setGitImporting(false)
    }
  }

  const openDeployModal = (action: 'deploy' | 'restore', rel: Release) => {
    setDeployModal({ action, release: rel })
    setChosenTargetId(targets[0]?.id || '')
    setDeployReason(action === 'restore' ? tr`Manueller Restore auf ${rel.version_tag}` : '')
    setErr('')
  }

  const submitDeploy = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!deployModal || !chosenTargetId) return
    setTriggering(true)
    setErr('')
    try {
      const endpoint =
        deployModal.action === 'restore'
          ? `/api/v1/targets/${chosenTargetId}/restore`
          : `/api/v1/targets/${chosenTargetId}/deploy`
      const res = await apiFetch<{ deployment: Deployment }>(endpoint, {
        method: 'POST',
        body: JSON.stringify({
          release_id: deployModal.release.id,
          reason: deployReason,
        }),
      })
      setDeployModal(null)
      setActiveLogDepId(res.deployment.id)
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setTriggering(false)
    }
  }

  const openNewTarget = () => {
    setEditingTarget(null)
    setTForm({
      name: tr('Produktion'),
      environment: 'production',
      connection_type: 'agent',
      agent_id: agents[0]?.id || '',
      ssh_host: '',
      ssh_port: 22,
      ssh_user: 'root',
      ssh_auth_type: 'key',
      ssh_secret: '',
      ssh_host_fingerprint: '',
      strategy: project.project_type === 'docker' ? 'docker_compose' : project.project_type === 'config' ? 'mirror_snapshot' : 'symlink',
      deploy_root: project.project_type === 'iis' ? 'C:\\inetpub\\wwwroot\\' + project.slug : '/var/www/' + project.slug,
      shared_paths: '.env, uploads/',
      protected_paths: '.env, web.config',
      pre_switch_cmd: '',
      post_switch_cmd: '',
      healthcheck_type: 'none',
      healthcheck_target: '',
      healthcheck_timeout: 15,
      healthcheck_retries: 3,
      healthcheck_insecure_tls: false,
      auto_rollback: true,
      require_web_2fa: false,
      keep_releases: 10,
      compose_file: 'docker-compose.yml',
    })
    setShowTargetModal(true)
  }

  const openEditTarget = (t: Target) => {
    setEditingTarget(t)
    setTForm({
      name: t.name,
      environment: t.environment,
      connection_type: t.connection_type,
      agent_id: t.agent_id || '',
      ssh_host: t.ssh_host || '',
      ssh_port: t.ssh_port || 22,
      ssh_user: t.ssh_user || '',
      ssh_auth_type: t.ssh_auth_type || 'key',
      ssh_secret: '',
      ssh_host_fingerprint: t.ssh_host_fingerprint || '',
      strategy: t.strategy,
      deploy_root: t.deploy_root,
      shared_paths: (t.shared_paths || []).join(', '),
      protected_paths: (t.protected_paths || []).join(', '),
      pre_switch_cmd: t.pre_switch_cmd || '',
      post_switch_cmd: t.post_switch_cmd || '',
      healthcheck_type: t.healthcheck_type || 'none',
      healthcheck_target: t.healthcheck_target || '',
      healthcheck_timeout: t.healthcheck_timeout || 15,
      healthcheck_retries: t.healthcheck_retries || 3,
      healthcheck_insecure_tls: Boolean(t.healthcheck_insecure_tls),
      auto_rollback: t.auto_rollback,
      require_web_2fa: Boolean(t.require_web_2fa),
      keep_releases: t.keep_releases || 10,
      compose_file: t.compose_file || 'docker-compose.yml',
    })
    setShowTargetModal(true)
  }

  const saveTarget = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    const splitList = (s: string) =>
      s
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
    const payload = {
      ...tForm,
      agent_id: tForm.connection_type === 'agent' ? tForm.agent_id || null : null,
      shared_paths: splitList(tForm.shared_paths),
      protected_paths: splitList(tForm.protected_paths),
      update_ssh_secret: tForm.ssh_secret.length > 0,
    }
    try {
      if (editingTarget) {
        await apiFetch(`/api/v1/targets/${editingTarget.id}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        })
      } else {
        await apiFetch(`/api/v1/projects/${slug}/targets`, {
          method: 'POST',
          body: JSON.stringify(payload),
        })
      }
      setShowTargetModal(false)
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const deleteTarget = async (t: Target) => {
    if (!confirm(tr`Zielsystem "${t.name}" löschen?`)) return
    await apiFetch(`/api/v1/targets/${t.id}`, { method: 'DELETE' })
    load()
  }

  const resetTargetSSHKey = async (t: Target) => {
    if (
      !confirm(
        tr`Gespeicherten SSH-Host-Key (${t.ssh_host_fingerprint}) für "${t.name}" zurücksetzen?\nBeim nächsten Deployment wird der neue Server-Key per Trust-On-First-Use gespeichert.`,
      )
    ) {
      return
    }
    setErr('')
    try {
      const res = await apiFetch<{ target: Target }>(`/api/v1/targets/${t.id}/reset-ssh-key`, {
        method: 'POST',
        body: JSON.stringify({}),
      })
      if (editingTarget?.id === t.id) {
        setEditingTarget(res.target)
        setTForm((prev) => ({ ...prev, ssh_host_fingerprint: '' }))
      }
      setInfoMsg(tr`SSH-Host-Key für „${t.name}“ wurde zurückgesetzt.`)
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const deleteOrArchiveRelease = async (rel: Release) => {
    const hasDeploys = deployments.some((d) => d.release_id === rel.id)
    const isUndeployedDraft = rel.status === 'draft' && !hasDeploys
    const msg = isUndeployedDraft
      ? tr`Entwurf "${rel.version_tag}" endgültig verwerfen?\nDas Archiv wird gelöscht und das Versions-Tag ist wieder frei.`
      : tr`Archivdatei (.tar.gz) von "${rel.version_tag}" zur Speicherfreigabe löschen?\nChange-Notiz und Deployment-Historie bleiben vollständig erhalten.`
    if (!confirm(msg)) return

    setErr('')
    setInfoMsg('')
    try {
      const res = await apiFetch<{ status: string; freed_bytes: number }>(`/api/v1/releases/${rel.id}`, {
        method: 'DELETE',
      })
      if (res.status === 'deleted') {
        setInfoMsg(tr`Entwurf ${rel.version_tag} verworfen (${fmtBytes(res.freed_bytes)} freigegeben).`)
      } else {
        setInfoMsg(tr`Archiv von ${rel.version_tag} bereinigt (${fmtBytes(res.freed_bytes)} freigegeben) – Historie bleibt erhalten.`)
      }
      load()
    } catch (e: any) {
      setErr(e.message)
    }
  }

  const pruneOldReleases = async () => {
    if (
      !confirm(
        tr`Alte veröffentlichte Release-Archive aufräumen?\nDie neuesten ${pruneKeep} veröffentlichten Releases sowie alle LIVE-/Rollback-Stände und offenen Entwürfe bleiben geschützt.`,
      )
    ) {
      return
    }
    setPruning(true)
    setErr('')
    setInfoMsg('')
    try {
      const res = await apiFetch<{ pruned_count: number; freed_bytes: number }>(`/api/v1/projects/${slug}/prune-releases`, {
        method: 'POST',
        body: JSON.stringify({ keep_releases: pruneKeep }),
      })
      if (res.pruned_count > 0) {
        setInfoMsg(tr`${res.pruned_count} alte Archive bereinigt (${fmtBytes(res.freed_bytes)} Speicherplatz freigegeben).`)
      } else {
        setInfoMsg(tr('Keine überzähligen Alt-Archive zum Bereinigen gefunden.'))
      }
      load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setPruning(false)
    }
  }

  const openEditProject = () => {
    setEpName(project.name)
    setEpType(project.project_type || 'web')
    setEpDesc(project.description || '')
    setEpGitURL(project.git_repo_url || '')
    setEpGitBranch(project.git_branch || 'main')
    setEpGitToken('')
    setErr('')
    setShowEditProject(true)
  }

  const saveEditProject = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingProject(true)
    setErr('')
    try {
      await apiFetch(`/api/v1/projects/${slug}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: epName,
          description: epDesc,
          project_type: epType,
          git_repo_url: epGitURL,
          git_branch: epGitBranch,
          git_token: epGitToken,
          update_git_token: epGitToken.length > 0,
        }),
      })
      setShowEditProject(false)
      setInfoMsg(tr('Projekt-Einstellungen & Kategorie gespeichert.'))
      load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setSavingProject(false)
    }
  }

  const deleteProject = async () => {
    if (!confirm(tr`Projekt "${project.name}" und seine gesamte Historie endgültig löschen?`)) return
    await apiFetch(`/api/v1/projects/${slug}`, { method: 'DELETE' })
    navigate('/')
  }

  const copyText = (key: string, txt: string) => {
    navigator.clipboard.writeText(txt)
    setCopied(key)
    setTimeout(() => setCopied(''), 2000)
  }

  const pushReleaseToChocoRepo = async () => {
    if (!selectedRelease || !chocoInfo?.metadata) return
    const targetVer = chocoVersionInput.trim() || chocoInfo.suggested_version || chocoInfo.metadata.version
    if (
      !confirm(
        tr`Paket "${chocoInfo.metadata.id}" in Version "${targetVer}" jetzt als .nupkg bauen und nach ${
          chocoInfo.repo_url || '–'
        } pushen?`,
      )
    ) {
      return
    }
    setPushingChoco(true)
    setErr('')
    setInfoMsg('')
    try {
      const res = await apiFetch<{
        package_id: string
        package_version: string
        nupkg_size: number
        repo_url: string
      }>(`/api/v1/releases/${selectedRelease.id}/choco-push`, {
        method: 'POST',
        body: JSON.stringify({ version_override: targetVer }),
      })
      setInfoMsg(
        tr`📦 Paket ${res.package_id}.${res.package_version}.nupkg (${fmtBytes(
          res.nupkg_size,
        )}) wurde erfolgreich nach ${res.repo_url} gepusht!`,
      )
      await load()
    } catch (e: any) {
      setErr(e.message)
    } finally {
      setPushingChoco(false)
    }
  }

  const hasDownloadableRelease = releases.some((r) => r.status !== 'archived')

  const aiSnippet = tr`Projekt in ${APP_NAME}: "${project.name}" (Slug: ${project.slug})
${APP_NAME} URL: ${publicURL}
API-Endpunkt (Entwurf einreichen): POST ${publicURL}/api/v1/projects/${project.slug}/releases
Workspace-Download (aktueller Stand): ${publicURL}/api/v1/projects/${project.slug}/workspace.zip

Vorgehen für KI-Assistenten (Windows mit PowerShell 7):
1. Einmalig persönliches Editor-Token speichern (oder als $env:RV_TOKEN übergeben):
   pwsh .\\push_release.ps1 save-token -Server "${publicURL}" -Token "rvt_DEIN_EDITOR_TOKEN"
2. Optional aktuellen Projektstand vom Server nachziehen (erstellt Backups lokaler Änderungen):
   pwsh .\\push_release.ps1 pull -Dir . -Server "${publicURL}" -Project "${project.slug}"
3. Diff gegen das letzte Release auf dem Server prüfen:
   pwsh .\\push_release.ps1 diff -Dir . -Server "${publicURL}" -Project "${project.slug}"
4. Neuen Entwurf inkl. deutscher Markdown-Change-Notiz einreichen (niemals direkt live schalten!):
   pwsh .\\push_release.ps1 push -Dir . -Server "${publicURL}" -Project "${project.slug}" \`
     -Version "v1.0.x" \`
     -Summary "Kurzfassung der Änderung" \`
     -Note "## Änderungen\`n- ...\`n\`n## Hinweise / Risiko\`n- ..."
5. Die zurückgegebene Review-URL an den Projektverantwortlichen übergeben, damit dieser nach Prüfung auf "Commit" klickt.`

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <button onClick={() => navigate('/')} className="btn-secondary mt-0.5 px-2.5 py-2">
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-bold text-white">{project.name}</h1>
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-400">/{project.slug}</span>
              <span className="rounded bg-brand-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase text-brand-300">
                {project.project_type}
              </span>
              <RoleBadge role={project.effective_role} />
              {canWrite && (
                <button
                  onClick={openEditProject}
                  className="btn-secondary px-2 py-1 text-xs"
                  title={tr('Projektname, Kategorie & Beschreibung bearbeiten')}
                >
                  <Edit3 className="h-3.5 w-3.5" /> {tr('Kategorie / Details')}
                </button>
              )}
            </div>
            {project.description && <p className="mt-1 text-sm text-slate-400">{project.description}</p>}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {hasDownloadableRelease && (
            <>
              <a
                href={withBase(withLang(`/api/v1/projects/${project.slug}/workspace.zip`))}
                className="btn-secondary border-brand-500/40 text-brand-200 hover:bg-brand-500/15"
                title={tr('Manueller .zip-Download inkl. fertiger .releasevault.json & Kurzanleitung')}
              >
                <Download className="h-4 w-4" /> .zip
              </a>
            </>
          )}
          {canWrite && project.git_repo_url && (
            <button onClick={handleGitImport} disabled={gitImporting} className="btn-secondary">
              <GitBranch className="h-4 w-4" /> {gitImporting ? tr('Importiere...') : tr`Git-Import (${project.git_branch})`}
            </button>
          )}
          {canWrite && (
            <button
              onClick={() => {
                setUpFile(null)
                setPackedSummary('')
                setShowUpload(true)
              }}
              className="btn-primary"
            >
              <Upload className="h-4 w-4" /> {tr('Ordner / Version pushen')}
            </button>
          )}
          {isAdmin && (
            <button onClick={deleteProject} className="btn-danger px-2.5" title={tr('Projekt löschen')}>
              <Trash2 className="h-4 w-4" />
            </button>
          )}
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

      {infoMsg && (
        <div className="flex items-center justify-between rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-300">
          <span>{infoMsg}</span>
          <button onClick={() => setInfoMsg('')} className="ml-3 text-emerald-300 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Active Target Status Bar */}
      {targets.length > 0 && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {targets.map((t) => (
            <div key={t.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-medium text-white">{t.name}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">
                    {t.environment} • {t.strategy}
                  </span>
                </div>
                <p className="mt-0.5 font-mono text-xs text-slate-400">
                  {t.connection_type === 'agent' ? (
                    <span className={t.agent_online ? 'text-emerald-400' : 'text-red-400'}>
                      ● {t.agent_name || tr('Kein Agent')} ({t.agent_online ? 'Online' : 'Offline'})
                    </span>
                  ) : (
                    <span className="text-sky-400">SSH: {t.ssh_user}@{t.ssh_host}</span>
                  )}
                </p>
              </div>
              <div className="text-right">
                <div className="text-[11px] text-slate-500">{tr('Live-Version')}</div>
                <div className="font-mono text-sm font-semibold text-emerald-400">{t.active_version_tag || '–'}</div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800 pb-2">
        {[
          { id: 'releases', label: tr`Releases & Change-Notizen (${releases.length})`, icon: Rocket },
          { id: 'diff', label: tr('Code-Diff'), icon: FileDiffIcon },
          { id: 'targets', label: tr`Zielsysteme (${targets.length})`, icon: Server },
          { id: 'history', label: tr`Commit- & Restore-Verlauf (${deployments.length})`, icon: History },
          { id: 'ai', label: tr('KI-Anbindung & CLI'), icon: Bot },
        ].map((item) => {
          const Icon = item.icon
          const active = tab === item.id
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id as any)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${
                active ? 'bg-brand-600/20 text-brand-300 ring-1 ring-brand-500/40' : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              {item.label}
            </button>
          )
        })}
      </div>

      {/* TAB 1: RELEASES & CHANGE-NOTIZEN */}
      {tab === 'releases' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Timeline list */}
          <div className="space-y-2 lg:col-span-5">
            {canRelease && releases.filter((r) => r.status === 'published').length > 1 && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/60 px-3.5 py-2.5 text-xs">
                <div className="flex items-center gap-2 text-slate-300">
                  <span>{tr('Behalte letzte')}</span>
                  <input
                    type="number"
                    min={1}
                    max={200}
                    value={pruneKeep}
                    onChange={(e) => setPruneKeep(Math.max(1, Number(e.target.value) || 1))}
                    className="input w-16 px-2 py-1 text-center text-xs"
                  />
                  <span>{tr('Releases')}</span>
                </div>
                <button onClick={pruneOldReleases} disabled={pruning} className="btn-secondary py-1 text-xs">
                  <Trash2 className="h-3.5 w-3.5" /> {pruning ? tr('Bereinige...') : tr('Alt-Archive aufräumen')}
                </button>
              </div>
            )}
            {releases.length === 0 ? (
              <div className="card py-10 text-center text-sm text-slate-400">
                {tr('Noch keine Versionen vorhanden. Lade ein Archiv hoch oder nutze die KI-Anbindung im Tab „KI-Anbindung & CLI“.')}
              </div>
            ) : (
              releases.map((r) => {
                const isSelected = selectedRelease?.id === r.id
                const activeOnTargets = targets.filter((t) => t.active_release_id === r.id)
                return (
                  <div
                    key={r.id}
                    onClick={() => setSelectedRelId(r.id)}
                    className={`cursor-pointer rounded-xl border p-4 transition ${
                      isSelected
                        ? 'border-brand-500 bg-brand-950/25'
                        : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-bold text-white">{r.version_tag}</span>
                          <StatusBadge status={r.status} />
                          {activeOnTargets.map((t) => (
                            <span
                              key={t.id}
                              className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-semibold text-emerald-300"
                            >
                              LIVE: {t.name}
                            </span>
                          ))}
                          {r.choco_pushed_at && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-orange-500/20 px-2 py-0.5 text-[10px] font-semibold text-orange-300 ring-1 ring-orange-500/30">
                              <Package className="h-2.5 w-2.5" /> Choco: {r.choco_package_version || r.version_tag}
                            </span>
                          )}
                        </div>
                        <p className="mt-1 text-sm text-slate-300">{r.change_summary || tr('Keine Kurzfassung')}</p>
                      </div>
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                      <span>
                        {r.author_name} • {r.source_type}
                      </span>
                      <span>
                        {r.total_files} {tr('Dateien (')}{fmtBytes(r.archive_size)}) • {fmtDate(r.created_at)}
                      </span>
                    </div>
                  </div>
                )
              })
            )}
          </div>

          {/* Release Details & Actions */}
          <div className="lg:col-span-7">
            {selectedRelease ? (
              <div className="card space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <h2 className="font-mono text-xl font-bold text-white">{selectedRelease.version_tag}</h2>
                      <StatusBadge status={selectedRelease.status} />
                    </div>
                    <p className="mt-1 text-xs text-slate-400">
                      {tr('Erstellt am')} {fmtDate(selectedRelease.created_at)} {tr('von')} <strong>{selectedRelease.author_name}</strong>
                      {selectedRelease.git_commit ? ` • Git: ${selectedRelease.git_commit}` : ''}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                      SHA-256: {selectedRelease.archive_sha256}
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {selectedRelease.status === 'archived' ? (
                      <span className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs text-slate-400">
                        {tr('Archivdatei bereinigt • Historie & Change-Notiz erhalten')}
                      </span>
                    ) : (
                      <>
                        <a
                          href={withBase(withLang(`/api/v1/releases/${selectedRelease.id}/workspace.zip`))}
                          className="btn-secondary border-brand-500/40 text-brand-200 hover:bg-brand-500/15 px-3 py-1.5 text-xs"
                          title={tr('Als fertigen Projektordner (.zip inkl. .releasevault.json) herunterladen')}
                        >
                          <Download className="h-3.5 w-3.5" /> Workspace (.zip)
                        </a>
                        <a
                          href={withBase(`/api/v1/releases/${selectedRelease.id}/download`)}
                          className="btn-secondary px-3 py-1.5 text-xs"
                        >
                          <Download className="h-3.5 w-3.5" /> .tar.gz
                        </a>
                        {canRelease && targets.length > 0 && (
                          <>
                            <button
                              onClick={() => openDeployModal('deploy', selectedRelease)}
                              className="btn-success py-1.5 text-xs"
                            >
                              <Rocket className="h-3.5 w-3.5" /> {tr('Commit auf Ziel')}
                            </button>
                            <button
                              onClick={() => openDeployModal('restore', selectedRelease)}
                              className="btn-secondary border-orange-500/40 text-orange-300 hover:bg-orange-500/10 py-1.5 text-xs"
                            >
                              <RotateCcw className="h-3.5 w-3.5" /> {tr('1-Klick-Restore')}
                            </button>
                          </>
                        )}
                        {(() => {
                          const isProtected = protectedReleaseIds.includes(selectedRelease.id)
                          const hasDeploys = deployments.some((d) => d.release_id === selectedRelease.id)
                          const isUndeployedDraft = selectedRelease.status === 'draft' && !hasDeploys
                          if (isUndeployedDraft && canWrite) {
                            return (
                              <button
                                onClick={() => deleteOrArchiveRelease(selectedRelease)}
                                className="btn-danger px-2.5 py-1.5 text-xs"
                                title={tr('Entwurf verwerfen und Archivdatei löschen')}
                              >
                                <Trash2 className="h-3.5 w-3.5" /> {tr('Entwurf verwerfen')}
                              </button>
                            )
                          }
                          if (!isUndeployedDraft && canRelease) {
                            return (
                              <button
                                onClick={() => deleteOrArchiveRelease(selectedRelease)}
                                disabled={isProtected}
                                className="btn-secondary px-2.5 py-1.5 text-xs text-red-300 hover:border-red-500/40 hover:bg-red-500/10 disabled:cursor-not-allowed disabled:opacity-40"
                                title={
                                  isProtected
                                    ? tr('Geschützt: Diese Version ist aktuell LIVE oder unmittelbares Rollback-Ziel')
                                    : tr('Nur .tar.gz-Archivdatei entfernen (Change-Notiz & Historie bleiben erhalten)')
                                }
                              >
                                <Trash2 className="h-3.5 w-3.5" /> {tr('Archiv bereinigen')}
                              </button>
                            )
                          }
                          return null
                        })()}
                      </>
                    )}
                  </div>
                </div>

                {!canRelease && (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs text-slate-400">
                    {tr('Hinweis: Deine Rolle in diesem Projekt ist')} <strong>{project.effective_role}</strong>{tr('. Für produktive Commits, Restores oder Chocolatey-Repo-Pushes wird die Rolle')} <strong>releaser</strong> {tr('benötigt.')}
                  </div>
                )}

                {(chocoInfo?.detected || project.project_type === 'chocolatey') && selectedRelease.status !== 'archived' && (
                  <div className="rounded-xl border border-orange-500/35 bg-orange-950/20 p-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5">
                        <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-orange-500/20 text-orange-300 ring-1 ring-orange-500/30">
                          <Package className="h-4 w-4" />
                        </div>
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="text-sm font-semibold text-white">
                              {tr('Chocolatey-Paketierung')} {chocoInfo?.metadata ? `(${chocoInfo.metadata.id})` : ''}
                            </h3>
                            {selectedRelease.choco_pushed_at && (
                              <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[11px] font-semibold text-emerald-300 ring-1 ring-emerald-500/30">
                                {tr('✓ Im Repo: v')}{selectedRelease.choco_package_version} ({fmtDate(selectedRelease.choco_pushed_at)})
                              </span>
                            )}
                          </div>
                          {chocoInfo?.detected && chocoInfo.metadata ? (
                            <p className="mt-0.5 text-xs text-slate-300">
                              {tr('Quelle:')} <code className="text-orange-200">{chocoInfo.metadata.nuspec_path}</code>
                              {chocoInfo.metadata.title ? ` • ${chocoInfo.metadata.title}` : ''}
                              {tr` • .nuspec-Version: ${chocoInfo.metadata.version || '–'}`}
                            </p>
                          ) : (
                            <p className="mt-0.5 text-xs text-orange-200">
                              {tr('Noch keine')} <code className="font-mono">.nuspec</code>{tr('- oder')} <code className="font-mono">.nupkg</code>{tr('-Datei in diesem Release gefunden. Lege im Projektordner eine')} <code className="font-mono">.nuspec</code> {tr('samt')} <code className="font-mono">tools\chocolateyInstall.ps1</code> {tr('ab.')}
                            </p>
                          )}
                        </div>
                      </div>

                      {chocoInfo?.detected && chocoInfo.metadata && (
                        <a
                          href={withBase(
                            `/api/v1/releases/${selectedRelease.id}/download.nupkg${
                              chocoVersionInput.trim() ? `?version=${encodeURIComponent(chocoVersionInput.trim())}` : ''
                            }`,
                          )}
                          className="btn-secondary border-orange-500/40 text-orange-200 hover:bg-orange-500/15 px-3 py-1.5 text-xs"
                          title={tr('Generiert das fertige .nupkg-Paket direkt aus diesem Release zum Download')}
                        >
                          <Download className="h-3.5 w-3.5" /> {tr('.nupkg laden')}
                        </a>
                      )}
                    </div>

                    {chocoInfo?.detected && chocoInfo.metadata && canRelease && (
                      <div className="space-y-2.5 border-t border-orange-500/20 pt-3">
                        {chocoInfo.already_in_repo && chocoVersionInput.trim() === (chocoInfo.suggested_version || '') && (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-orange-500/35 bg-orange-950/30 px-3 py-2 text-xs text-orange-200">
                            <span>
                              ⚠ Version <code className="font-mono font-semibold">{chocoInfo.suggested_version}</code> {tr('liegt bereits im Chocolatey-Repo (Überschreib-Schutz')} <code className="font-mono">allowOverrideExistingPackageOnPush=false</code> {tr('aktiv).')}
                            </span>
                            {!chocoInfo.metadata.is_prebuilt && chocoInfo.next_patch_version && (
                              <button
                                type="button"
                                onClick={() => setChocoVersionInput(chocoInfo.next_patch_version || '')}
                                className="rounded bg-orange-500/20 px-2.5 py-1 font-mono text-[11px] font-semibold text-orange-100 ring-1 ring-orange-400/40 hover:bg-orange-500/30"
                              >
                                {tr('→ Version')} {chocoInfo.next_patch_version} {tr('übernehmen')}
                              </button>
                            )}
                          </div>
                        )}

                        <div className="flex flex-wrap items-end justify-between gap-3">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <div>
                              <label className="mb-1 block text-[11px] text-slate-300">{tr('NuGet / Paket-Version für Push')}</label>
                              <input
                                className="input w-36 py-1.5 font-mono text-xs"
                                value={chocoVersionInput}
                                disabled={chocoInfo.metadata.is_prebuilt}
                                onChange={(e) => setChocoVersionInput(e.target.value)}
                                placeholder="1.0.0"
                              />
                            </div>
                            <div className="text-xs text-slate-400 pt-4">
                              {tr('Ziel-Repo:')}{' '}
                              <span className="font-mono text-slate-200">
                                {chocoInfo.repo_url || 'http://choco.example.com/chocolatey'}
                              </span>
                            </div>
                          </div>

                          {chocoInfo.repo_configured ? (
                            <button
                              type="button"
                              onClick={pushReleaseToChocoRepo}
                              disabled={pushingChoco}
                              className="btn-primary bg-orange-600 hover:bg-orange-500 text-xs py-2"
                            >
                              <Package className="h-4 w-4" />{' '}
                              {pushingChoco
                                ? tr('Baue .nupkg & pushe...')
                                : selectedRelease.choco_pushed_at
                                ? tr('Erneut bauen & ins Choco-Repo pushen')
                                : tr('Pack & Push ins Choco-Repo')}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => navigate('/users')}
                              className="btn-secondary border-orange-500/40 text-orange-200 text-xs"
                            >
                              {tr('API-Key unter „Benutzer → Chocolatey Repo“ hinterlegen')}
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {canRelease && targets.length === 0 && project.project_type !== 'chocolatey' && !chocoInfo?.detected && (
                  <div className="rounded-lg border border-orange-500/30 bg-orange-500/10 px-3 py-2 text-xs text-orange-200">
                    {tr('Lege im Tab')} <strong>{tr('Zielsysteme')}</strong> {tr('zuerst ein Ziel (Linux/Windows Agent oder SSH) an, um Versionen zu veröffentlichen.')}
                  </div>
                )}

                {/* Change Note */}
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white">{tr('Change-Notiz & Dokumentation')}</h3>
                    {canWrite && !editingNote && (
                      <button onClick={() => setEditingNote(true)} className="text-xs text-brand-400 hover:underline inline-flex items-center gap-1">
                        <Edit3 className="h-3.5 w-3.5" /> {tr('Bearbeiten')}
                      </button>
                    )}
                  </div>

                  {editingNote ? (
                    <div className="space-y-2.5">
                      <input
                        className="input"
                        value={noteSummary}
                        onChange={(e) => setNoteSummary(e.target.value)}
                        placeholder={tr('Kurzfassung')}
                      />
                      <textarea
                        className="input font-mono text-xs"
                        rows={8}
                        value={noteBody}
                        onChange={(e) => setNoteBody(e.target.value)}
                        placeholder={tr('Ausführliche Change-Notiz (Markdown)...')}
                      />
                      <div className="flex justify-end gap-2">
                        <button onClick={() => setEditingNote(false)} className="btn-secondary text-xs">
                          {tr('Abbrechen')}
                        </button>
                        <button onClick={saveChangeNote} className="btn-primary text-xs">
                          <Check className="h-3.5 w-3.5" /> {tr('Notiz speichern')}
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-4">
                      <p className="mb-2 font-medium text-brand-200">{selectedRelease.change_summary}</p>
                      <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-slate-300">
                        {selectedRelease.change_note || tr('Keine ausführliche Change-Notiz hinterlegt.')}
                      </pre>
                    </div>
                  )}
                </div>

                {/* Diff Summary preview */}
                {selectedRelease.diff_summary && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-3 text-xs">
                    <div className="flex items-center gap-4">
                      <span className="text-emerald-400 font-semibold">
                        +{selectedRelease.diff_summary.added?.length || 0} {tr('neu')}
                      </span>
                      <span className="text-orange-300 font-semibold">
                        ~{selectedRelease.diff_summary.modified?.length || 0} {tr('geändert')}
                      </span>
                      <span className="text-red-400 font-semibold">
                        -{selectedRelease.diff_summary.deleted?.length || 0} {tr('entfernt')}
                      </span>
                      <span className="text-slate-500">
                        ({selectedRelease.diff_summary.unchanged_count || 0} {tr('unverändert)')}
                      </span>
                    </div>
                    <button
                      onClick={() => {
                        const idx = releases.findIndex((r) => r.id === selectedRelease.id)
                        setDiffToId(selectedRelease.id)
                        setDiffFromId(idx + 1 < releases.length ? releases[idx + 1].id : '')
                        setTab('diff')
                      }}
                      className="text-brand-400 hover:underline"
                    >
                      {tr('Vollständigen Code-Diff öffnen →')}
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div className="card py-12 text-center text-sm text-slate-500">{tr('Wähle links ein Release aus.')}</div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: CODE DIFF */}
      {tab === 'diff' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center gap-3">
            <div className="flex-1 min-w-[200px]">
              <label className="mb-1 block text-xs text-slate-400">{tr('Basis-Version (Alt)')}</label>
              <select className="input" value={diffFromId} onChange={(e) => setDiffFromId(e.target.value)}>
                <option value="">{tr('(Leer / Initial-Stand)')}</option>
                {releases.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.version_tag} – {r.change_summary.slice(0, 40)}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex-1 min-w-[200px]">
              <label className="mb-1 block text-xs text-slate-400">{tr('Ziel-Version (Neu)')}</label>
              <select className="input" value={diffToId} onChange={(e) => setDiffToId(e.target.value)}>
                {releases.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.version_tag} – {r.change_summary.slice(0, 40)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {manifestDiff && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <div className="card max-h-[65vh] overflow-y-auto space-y-1 lg:col-span-4">
                <h3 className="mb-2 text-xs font-semibold uppercase text-slate-400">
                  {tr('Geänderte Dateien (')}{manifestDiff.added.length + manifestDiff.modified.length + manifestDiff.deleted.length})
                </h3>
                {manifestDiff.added.map((f) => (
                  <button
                    key={'a:' + f.path}
                    onClick={() => loadFileDiff(f.path)}
                    className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-slate-800 ${
                      selectedFileDiff?.path === f.path ? 'bg-slate-800 text-white' : 'text-emerald-400'
                    }`}
                  >
                    <span className="font-bold">+</span> <span className="truncate">{f.path}</span>
                  </button>
                ))}
                {manifestDiff.modified.map((f) => (
                  <button
                    key={'m:' + f.path}
                    onClick={() => loadFileDiff(f.path)}
                    className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-slate-800 ${
                      selectedFileDiff?.path === f.path ? 'bg-slate-800 text-white' : 'text-orange-300'
                    }`}
                  >
                    <span className="font-bold">~</span> <span className="truncate">{f.path}</span>
                  </button>
                ))}
                {manifestDiff.deleted.map((f) => (
                  <button
                    key={'d:' + f.path}
                    onClick={() => loadFileDiff(f.path)}
                    className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-slate-800 ${
                      selectedFileDiff?.path === f.path ? 'bg-slate-800 text-white' : 'text-red-400'
                    }`}
                  >
                    <span className="font-bold">-</span> <span className="truncate">{f.path}</span>
                  </button>
                ))}
                {manifestDiff.added.length + manifestDiff.modified.length + manifestDiff.deleted.length === 0 && (
                  <p className="py-4 text-xs text-slate-500">{tr('Keine Dateiunterschiede zwischen diesen Versionen.')}</p>
                )}
              </div>

              <div className="card max-h-[65vh] overflow-auto lg:col-span-8 p-0">
                {selectedFileDiff ? (
                  <div>
                    <div className="sticky top-0 flex items-center justify-between border-b border-slate-800 bg-slate-900 px-4 py-2.5 font-mono text-xs">
                      <span className="text-white">{selectedFileDiff.path}</span>
                      <span className="space-x-2">
                        <span className="text-emerald-400">+{selectedFileDiff.added}</span>
                        <span className="text-red-400">-{selectedFileDiff.deleted}</span>
                      </span>
                    </div>
                    {selectedFileDiff.is_binary ? (
                      <div className="p-6 text-sm text-slate-400">{tr('Binärdatei – kein Text-Diff verfügbar.')}</div>
                    ) : (
                      <div className="font-mono text-xs">
                        {selectedFileDiff.lines.map((l, idx) => {
                          const bg =
                            l.type === 'add'
                              ? 'bg-emerald-500/15 text-emerald-200'
                              : l.type === 'del'
                                ? 'bg-red-500/15 text-red-200'
                                : l.type === 'hunk'
                                  ? 'bg-brand-500/15 text-brand-300 font-semibold'
                                  : 'text-slate-400'
                          const prefix = l.type === 'add' ? '+' : l.type === 'del' ? '-' : l.type === 'hunk' ? '' : ' '
                          return (
                            <div key={idx} className={`flex px-3 py-0.5 ${bg}`}>
                              <span className="w-10 shrink-0 select-none pr-2 text-right text-slate-600">{l.old_line || ''}</span>
                              <span className="w-10 shrink-0 select-none pr-3 text-right text-slate-600">{l.new_line || ''}</span>
                              <span className="whitespace-pre-wrap break-all">
                                {prefix}
                                {l.content}
                              </span>
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="p-10 text-center text-sm text-slate-500">
                    {tr('Klicke links auf eine Datei, um den zeilengenauen Diff anzuzeigen.')}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: TARGETS */}
      {tab === 'targets' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-sm text-slate-400">
              {tr('Ein Projekt kann beliebig viele Zielsysteme haben (z. B. Staging + Produktion, Linux/Windows Agent oder agentless SSH). Änderungen an Zielen und Shell-Hooks sind Administratoren vorbehalten.')}
            </p>
            {canManageTargets && (
              <button onClick={openNewTarget} className="btn-primary">
                <Plus className="h-4 w-4" /> {tr('Zielsystem hinzufügen')}
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {targets.map((t) => (
              <div key={t.id} className="card space-y-3">
                <div className="flex items-start justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="font-semibold text-white">{t.name}</h3>
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-xs uppercase text-slate-300">{t.environment}</span>
                      <span className="rounded bg-brand-500/15 px-2 py-0.5 font-mono text-xs text-brand-300">{t.strategy}</span>
                      {t.require_web_2fa && (
                        <span
                          className="rounded bg-orange-500/15 px-2 py-0.5 text-[11px] font-semibold text-orange-300 ring-1 ring-orange-500/30"
                          title={tr('Commit & Restore nur interaktiv über den Browser (Authelia 2FA) erlaubt')}
                        >
                          {tr('🔒 2FA-Pflicht')}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 font-mono text-xs text-slate-400">{t.deploy_root}</p>
                  </div>
                  {canManageTargets && (
                    <div className="flex gap-1.5">
                      <button onClick={() => openEditTarget(t)} className="btn-secondary px-2 py-1 text-xs">
                        <Edit3 className="h-3.5 w-3.5" />
                      </button>
                      <button onClick={() => deleteTarget(t)} className="btn-danger px-2 py-1 text-xs">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-2 rounded-lg bg-slate-950/60 p-3 text-xs">
                  <div>
                    <span className="text-slate-500">{tr('Verbindung:')}</span>{' '}
                    <span className="text-slate-200">
                      {t.connection_type === 'agent' ? `Agent (${t.agent_name || '–'})` : `SSH (${t.ssh_user}@${t.ssh_host}:${t.ssh_port})`}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">{tr('Auto-Rollback:')}</span>{' '}
                    <span className={t.auto_rollback ? 'text-emerald-400' : 'text-orange-400'}>
                      {t.auto_rollback ? tr('Aktiviert') : tr('Deaktiviert')}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">{tr('Healthcheck:')}</span>{' '}
                    <span className="text-slate-200">{t.healthcheck_type === 'none' ? tr('Keiner') : `${t.healthcheck_type}: ${t.healthcheck_target}`}</span>
                    {t.healthcheck_type === 'http' && t.healthcheck_insecure_tls && (
                      <span className="ml-1.5 rounded bg-orange-500/15 px-1.5 py-0.5 text-[10px] text-orange-300" title={tr('TLS-Zertifikatsprüfung deaktiviert')}>
                        {tr('⚠ TLS-Skip')}
                      </span>
                    )}
                  </div>
                  <div>
                    <span className="text-slate-500">{tr('Behaltene Releases:')}</span> <span className="text-slate-200">{t.keep_releases}</span>
                  </div>
                  {t.connection_type === 'ssh' && (
                    <div className="col-span-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2">
                      <div className="truncate font-mono text-[11px]">
                        <span className="font-sans text-slate-500">{tr('SSH-Host-Key:')}</span>{' '}
                        <span className={t.ssh_host_fingerprint ? 'text-emerald-300' : 'text-slate-400'}>
                          {t.ssh_host_fingerprint || tr('Wird beim 1. Connect gespeichert (TOFU)')}
                        </span>
                      </div>
                      {canManageTargets && t.ssh_host_fingerprint && (
                        <button onClick={() => resetTargetSSHKey(t)} className="text-[11px] text-orange-300 hover:underline">
                          {tr('Key zurücksetzen')}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {targets.length === 0 && (
              <div className="card col-span-full py-10 text-center text-sm text-slate-400">
                {tr('Noch kein Zielsystem konfiguriert.')}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: DEPLOYMENT & RESTORE HISTORY */}
      {tab === 'history' && (
        <div className="card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-3">{tr('Aktion')}</th>
                <th className="py-2 pr-3">{tr('Ziel')}</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">{tr('Auslöser & Grund')}</th>
                <th className="py-2 pr-3">{tr('Zeit')}</th>
                <th className="py-2 text-right">Log</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {deployments.map((d) => (
                <tr key={d.id}>
                  <td className="py-3 pr-3">
                    {d.action === 'restore' ? (
                      <span className="inline-flex items-center gap-1 font-medium text-orange-300">
                        <RotateCcw className="h-3.5 w-3.5" /> Restore
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 font-medium text-brand-300">
                        <Rocket className="h-3.5 w-3.5" /> Commit
                      </span>
                    )}
                  </td>
                  <td className="py-3 pr-3 text-slate-200">{d.target_name}</td>
                  <td className="py-3 pr-3 font-mono text-xs text-white">
                    {d.previous_version_tag ? `${d.previous_version_tag} → ` : ''}
                    <strong>{d.version_tag}</strong>
                  </td>
                  <td className="py-3 pr-3">
                    <StatusBadge status={d.status} />
                    {d.drift_files?.length > 0 && (
                      <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-orange-300">
                        <ShieldAlert className="h-3 w-3" /> {d.drift_files.length} {tr('Drift-Dateien gesichert')}
                      </div>
                    )}
                  </td>
                  <td className="py-3 pr-3 text-xs text-slate-300">
                    <div>{d.triggered_by_name}</div>
                    {d.reason && <div className="text-slate-500">{d.reason}</div>}
                    {d.pre_snapshot_backup && (
                      <div className="font-mono text-[10px] text-slate-500">{tr('Pre-Snapshot:')} {d.pre_snapshot_backup}</div>
                    )}
                  </td>
                  <td className="py-3 pr-3 text-xs text-slate-400">
                    {fmtDate(d.started_at)}
                    {d.duration_ms ? ` (${(d.duration_ms / 1000).toFixed(1)}s)` : ''}
                  </td>
                  <td className="py-3 text-right">
                    <button onClick={() => setActiveLogDepId(d.id)} className="btn-secondary px-2.5 py-1 text-xs">
                      <Terminal className="h-3.5 w-3.5" /> Log
                    </button>
                  </td>
                </tr>
              ))}
              {deployments.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    {tr('Noch keine Deployments oder Restores durchgeführt.')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 5: KI-ANBINDUNG & CLI */}
      {tab === 'ai' && (
        <div className="space-y-4">
          <div className="card space-y-3 border-brand-500/30 bg-brand-950/15">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-semibold text-white">{tr('Projektstand herunterladen & lokal weiterarbeiten')}</h2>
                <p className="text-sm text-slate-300">
                  {tr('Teammitglieder mit')} <code>viewer</code>{tr('- oder')} <code>editor</code>{tr('-Berechtigung können hier den aktuellen Projektordner mit einem Klick herunterladen. Im ZIP sind')} <code>.releasevault.json</code>, <code>.releasevaultignore</code> {tr('und')} <code>ANTIGRAVITY_START.md</code> {tr('bereits fertig eingerichtet.')}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {hasDownloadableRelease && (
                  <a href={withBase(withLang(`/api/v1/projects/${project.slug}/workspace.zip`))} className="btn-primary">
                    <Download className="h-4 w-4" /> {tr('Aktuellen Workspace (.zip) laden')}
                  </a>
                )}
                <a href={withBase('/downloads/push_release.ps1')} className="btn-secondary">
                  <Download className="h-4 w-4" /> push_release.ps1 (CLI)
                </a>
              </div>
            </div>
          </div>

          <div className="card space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-semibold text-white">{tr('KI-Prompt & CLI-Befehle')}</h2>
                <p className="text-sm text-slate-400">
                  {tr('Kopiere diesen Kontext in deinen KI-Assistenten. Mit einem')} <code>editor</code>{tr('-API-Token kann ein Teamkollege Änderungen direkt als geprüften Entwurf einreichen – live geschaltet wird erst durch einen Berechtigten per „Commit“.')}
                </p>
              </div>
              <button onClick={() => copyText('ai', aiSnippet)} className="btn-primary">
                {copied === 'ai' ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}{' '}
                {copied === 'ai' ? tr('Kopiert!') : tr('Snippet kopieren')}
              </button>
            </div>
            <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-200">
              {aiSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* Upload Draft Modal (Folder OR .tar.gz!) */}
      {showUpload && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">{tr('Projektstand als Entwurf nach')} {APP_NAME} {tr('pushen')}</h3>
              <button onClick={() => setShowUpload(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleUpload} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-2 rounded-lg bg-slate-950 p-1">
                <button
                  type="button"
                  onClick={() => {
                    setUploadMode('folder')
                    setUpFile(null)
                    setPackedSummary('')
                  }}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-semibold transition ${
                    uploadMode === 'folder' ? 'bg-brand-600 text-onaccent' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <FolderOpen className="h-3.5 w-3.5" /> {tr('Projektordner wählen')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUploadMode('archive')
                    setUpFile(null)
                    setPackedSummary('')
                  }}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-semibold transition ${
                    uploadMode === 'archive' ? 'bg-brand-600 text-onaccent' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Upload className="h-3.5 w-3.5" /> {tr('.tar.gz-Archiv')}
                </button>
              </div>

              {uploadMode === 'folder' ? (
                <div className="rounded-lg border border-brand-500/30 bg-slate-950/70 p-3 space-y-2">
                  <label className="block text-xs font-medium text-slate-200">
                    {tr('Lokalen Arbeitsordner auswählen (z. B. deinen Projektordner) *')}
                  </label>
                  <input
                    type="file"
                    {...({ webkitdirectory: '', directory: '' } as any)}
                    multiple
                    className="input text-xs"
                    onChange={(e) => onSelectBrowserFolder(e.target.files)}
                  />
                  <p className="text-[11px] text-slate-400">
                    {tr('Dein Browser beachtet automatisch')} <code>.releasevaultignore</code>{tr(', blockiert Secrets (')}<code>.env</code>, <code>*.key</code>, <code>*.sqlite</code>{tr(') und signiert alle Dateien per SHA-256 – ganz ohne Terminal!')}
                  </p>
                  {packedSummary && (
                    <div className="rounded bg-emerald-500/15 px-2.5 py-1.5 font-mono text-xs text-emerald-300">
                      {packedSummary}
                    </div>
                  )}
                </div>
              ) : (
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Release-Archiv (.tar.gz) *')}</label>
                  <input
                    type="file"
                    accept=".tar.gz,.tgz"
                    className="input"
                    onChange={(e) => setUpFile(e.target.files?.[0] || null)}
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Versions-Tag (leer = Zeitstempel)')}</label>
                <input className="input font-mono" value={upVersion} onChange={(e) => setUpVersion(e.target.value)} placeholder="z. B. v1.2.0" />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Kurzfassung')}</label>
                <input className="input" value={upSummary} onChange={(e) => setUpSummary(e.target.value)} placeholder={tr('Was wurde geändert?')} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Change-Notiz (Markdown)')}</label>
                <textarea className="input font-mono text-xs" rows={4} value={upNote} onChange={(e) => setUpNote(e.target.value)} placeholder={tr('## Änderungen\n- ...')} />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowUpload(false)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button type="submit" disabled={uploading || packingFolder || !upFile} className="btn-primary">
                  {uploading ? tr('Lade hoch...') : packingFolder ? tr('Prüfe Ordner...') : tr('Als Entwurf einreichen')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Commit / Restore Confirmation Modal */}
      {deployModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">
                {deployModal.action === 'restore'
                  ? tr`1-Klick-Restore auf ${deployModal.release.version_tag}`
                  : tr`Commit ${deployModal.release.version_tag} auf Zielsystem`}
              </h3>
              <button onClick={() => setDeployModal(null)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={submitDeploy} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Zielsystem auswählen *')}</label>
                <select className="input" value={chosenTargetId} onChange={(e) => setChosenTargetId(e.target.value)} required>
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.environment} • {t.strategy}{tr(') – Aktiv:')} {t.active_version_tag || 'keine'}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Notiz / Grund (für Audit-Historie)')}</label>
                <input
                  className="input"
                  value={deployReason}
                  onChange={(e) => setDeployReason(e.target.value)}
                  placeholder={deployModal.action === 'restore' ? tr('Warum wird zurückgerollt?') : tr('Freigabe nach Prüfung')}
                />
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
                {tr('Das Zielsystem prüft vor dem Umschalten alle SHA-256-Prüfsummen und schaltet bei fehlgeschlagenem Healthcheck automatisch zurück.')}
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setDeployModal(null)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button
                  type="submit"
                  disabled={triggering}
                  className={deployModal.action === 'restore' ? 'btn-danger' : 'btn-success'}
                >
                  {triggering
                    ? tr('Starte...')
                    : deployModal.action === 'restore'
                      ? tr('Jetzt wiederherstellen')
                      : tr('Jetzt produktiv committen')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Target Create/Edit Modal */}
      {showTargetModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">
                {editingTarget ? tr`Zielsystem bearbeiten: ${editingTarget.name}` : tr('Neues Zielsystem konfigurieren')}
              </h3>
              <button onClick={() => setShowTargetModal(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={saveTarget} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Name *</label>
                  <input className="input" value={tForm.name} onChange={(e) => setTForm({ ...tForm, name: e.target.value })} required />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Umgebung')}</label>
                  <select className="input" value={tForm.environment} onChange={(e) => setTForm({ ...tForm, environment: e.target.value })}>
                    <option value="production">{tr('Produktion')}</option>
                    <option value="staging">Staging / Test</option>
                    <option value="dev">{tr('Entwicklung')}</option>
                    <option value="config">{tr('Server-Konfiguration')}</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Verbindungsart')}</label>
                  <select
                    className="input"
                    value={tForm.connection_type}
                    onChange={(e) => setTForm({ ...tForm, connection_type: e.target.value as any })}
                  >
                    <option value="agent">{tr('Vault-Agent (Linux & Windows)')}</option>
                    <option value="ssh">Agentless SSH / SFTP (Linux)</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Deploy- & Restore-Strategie')}</label>
                  <select className="input" value={tForm.strategy} onChange={(e) => setTForm({ ...tForm, strategy: e.target.value as any })}>
                    <option value="symlink">{tr('symlink (Empfohlen: atomarer Switch + releases/ + shared/)')}</option>
                    <option value="mirror_snapshot">{tr('mirror_snapshot (Starre Pfade/Konfigs + Pflicht-Pre-Snapshot)')}</option>
                    <option value="docker_compose">{tr('docker_compose (Atomarer Switch + docker compose up)')}</option>
                  </select>
                </div>
              </div>

              {tForm.connection_type === 'agent' ? (
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Zugewiesener Agent')}</label>
                  <select className="input" value={tForm.agent_id} onChange={(e) => setTForm({ ...tForm, agent_id: e.target.value })}>
                    <option value="">{tr('-- Agent wählen --')}</option>
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.online ? 'Online' : 'Offline'} {a.os ? `• ${a.os}/${a.arch}` : ''})
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div className="grid grid-cols-3 gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <input className="input" value={tForm.ssh_host} onChange={(e) => setTForm({ ...tForm, ssh_host: e.target.value })} placeholder="Host / IP" required />
                  <input type="number" className="input" value={tForm.ssh_port} onChange={(e) => setTForm({ ...tForm, ssh_port: Number(e.target.value) })} placeholder="22" />
                  <input className="input" value={tForm.ssh_user} onChange={(e) => setTForm({ ...tForm, ssh_user: e.target.value })} placeholder={tr('SSH User')} required />
                  <select className="input" value={tForm.ssh_auth_type} onChange={(e) => setTForm({ ...tForm, ssh_auth_type: e.target.value as any })}>
                    <option value="key">{tr('SSH Private Key (PEM)')}</option>
                    <option value="password">{tr('SSH Passwort')}</option>
                  </select>
                  <textarea
                    className="input col-span-2 font-mono text-xs"
                    rows={2}
                    value={tForm.ssh_secret}
                    onChange={(e) => setTForm({ ...tForm, ssh_secret: e.target.value })}
                    placeholder={editingTarget?.has_ssh_secret ? tr('(leer lassen = unverändert)') : tr('Private Key oder Passwort')}
                  />
                  <div className="col-span-3">
                    <label className="mb-1 block text-[11px] text-slate-400">
                      {tr('SSH-Host-Key-Fingerprint (optional vorab pinnen im Format')} <code className="font-mono">SHA256:...</code> {tr('– leer lassen für TOFU)')}
                    </label>
                    <div className="flex gap-2">
                      <input
                        className="input font-mono text-xs"
                        value={tForm.ssh_host_fingerprint}
                        onChange={(e) => setTForm({ ...tForm, ssh_host_fingerprint: e.target.value })}
                        placeholder={tr('z. B. SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU')}
                      />
                      {editingTarget?.ssh_host_fingerprint && (
                        <button
                          type="button"
                          onClick={() => resetTargetSSHKey(editingTarget)}
                          className="btn-secondary shrink-0 px-2.5 py-1 text-xs text-orange-300"
                        >
                          {tr('Key zurücksetzen')}
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Deploy-Zielpfad auf dem Server *')}</label>
                <input className="input font-mono" value={tForm.deploy_root} onChange={(e) => setTForm({ ...tForm, deploy_root: e.target.value })} required />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Shared-Pfade (symlink, kommagetrennt)')}</label>
                  <input className="input font-mono text-xs" value={tForm.shared_paths} onChange={(e) => setTForm({ ...tForm, shared_paths: e.target.value })} />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Geschützte Pfade (mirror_snapshot)')}</label>
                  <input className="input font-mono text-xs" value={tForm.protected_paths} onChange={(e) => setTForm({ ...tForm, protected_paths: e.target.value })} />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Pre-Switch-Befehl (optional)')}</label>
                  <input className="input font-mono text-xs" value={tForm.pre_switch_cmd} onChange={(e) => setTForm({ ...tForm, pre_switch_cmd: e.target.value })} placeholder={tr('z. B. npm ci --omit=dev')} />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Post-Switch-Befehl (optional)')}</label>
                  <input className="input font-mono text-xs" value={tForm.post_switch_cmd} onChange={(e) => setTForm({ ...tForm, post_switch_cmd: e.target.value })} placeholder={tr('z. B. systemctl reload nginx')} />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">{tr('Healthcheck')}</label>
                  <select className="input" value={tForm.healthcheck_type} onChange={(e) => setTForm({ ...tForm, healthcheck_type: e.target.value as any })}>
                    <option value="none">{tr('Keiner')}</option>
                    <option value="http">HTTP 2xx/3xx URL</option>
                    <option value="tcp">TCP Host:Port</option>
                    <option value="command">{tr('Shell-Befehl')}</option>
                  </select>
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-xs text-slate-300">{tr('Healthcheck-Ziel (URL / Port / Befehl)')}</label>
                  <input className="input font-mono text-xs" value={tForm.healthcheck_target} onChange={(e) => setTForm({ ...tForm, healthcheck_target: e.target.value })} placeholder="http://127.0.0.1:3000/health" />
                </div>
              </div>

              {tForm.healthcheck_type === 'http' && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5 text-xs">
                  <label className="flex items-center gap-2 text-slate-300">
                    <input
                      type="checkbox"
                      checked={tForm.healthcheck_insecure_tls}
                      onChange={(e) => setTForm({ ...tForm, healthcheck_insecure_tls: e.target.checked })}
                    />
                    <span>{tr('TLS-Zertifikatsprüfung überspringen (nur für lokale Self-Signed-/Localhost-HTTPS-Endpunkte)')}</span>
                  </label>
                  {tForm.healthcheck_insecure_tls && (
                    <p className="mt-1.5 text-[11px] text-orange-300">
                      {tr('⚠ Warnung: Deaktivierte Zertifikatsprüfung schwächt den MITM-Schutz beim Healthcheck (wird im Audit-Log protokolliert). Für öffentliche Domains deaktiviert lassen.')}
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                <label className="flex items-center gap-2 text-xs text-slate-200">
                  <input type="checkbox" checked={tForm.auto_rollback} onChange={(e) => setTForm({ ...tForm, auto_rollback: e.target.checked })} />
                  <strong>{tr('Automatisches Rollback')}</strong> {tr('bei Fehler oder fehlgeschlagenem Healthcheck')}
                </label>
                <div className="flex items-center gap-2 text-xs text-slate-300">
                  <span>{tr('Releases behalten:')}</span>
                  <input type="number" className="input w-20 py-1" min={2} max={100} value={tForm.keep_releases} onChange={(e) => setTForm({ ...tForm, keep_releases: Number(e.target.value) })} />
                </div>
              </div>

              <div className="rounded-lg border border-orange-500/30 bg-orange-950/20 p-3">
                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={tForm.require_web_2fa}
                    onChange={(e) => setTForm({ ...tForm, require_web_2fa: e.target.checked })}
                  />
                  <span>
                    <strong className="text-orange-300">{tr('🔒 Interaktive 2FA-Web-Freigabe erzwingen (Tier-0-Schutz)')}</strong>
                    <span className="mt-0.5 block text-slate-400">
                      {tr('API-Tokens dürfen weiterhin Entwürfe hochladen, aber produktive Commits & Restores auf diesem Zielsystem erfordern zwingend eine aktive Browser-Sitzung hinter Authelia 2FA.')}
                    </span>
                  </span>
                </label>
              </div>

              <div className="flex justify-end gap-2 pt-3">
                <button type="button" onClick={() => setShowTargetModal(false)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button type="submit" className="btn-primary">
                  {tr('Zielsystem speichern')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit Project Modal */}
      {showEditProject && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">{tr('Projekt & Kategorie bearbeiten')}</h3>
              <button onClick={() => setShowEditProject(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={saveEditProject} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Projektname *')}</label>
                <input className="input" value={epName} onChange={(e) => setEpName(e.target.value)} required />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">{tr('Kategorie (steuert die Gruppierung in der Übersicht) *')}</label>
                <select className="input" value={epType} onChange={(e) => setEpType(e.target.value)}>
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
                <textarea className="input" rows={2} value={epDesc} onChange={(e) => setEpDesc(e.target.value)} />
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2.5">
                <p className="text-xs font-medium text-slate-400">{tr('Optionale Git-Anbindung')}</p>
                <input className="input" value={epGitURL} onChange={(e) => setEpGitURL(e.target.value)} placeholder="https://github.com/org/repo.git" />
                <div className="grid grid-cols-2 gap-2">
                  <input className="input" value={epGitBranch} onChange={(e) => setEpGitBranch(e.target.value)} placeholder="main" />
                  <input
                    type="password"
                    className="input"
                    value={epGitToken}
                    onChange={(e) => setEpGitToken(e.target.value)}
                    placeholder={project.has_git_token ? tr('Leer = Token behalten') : 'Git Token (optional)'}
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowEditProject(false)} className="btn-secondary">
                  {tr('Abbrechen')}
                </button>
                <button type="submit" disabled={savingProject} className="btn-primary">
                  {savingProject ? tr('Speichere...') : tr('Speichern')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Live Log Modal */}
      {activeLogDepId && (
        <LiveLogModal
          deploymentId={activeLogDepId}
          onClose={() => setActiveLogDepId('')}
          onFinished={load}
        />
      )}
    </div>
  )
}

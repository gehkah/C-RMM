import { tr, tMsg } from './i18n'
export type Role = 'none' | 'viewer' | 'editor' | 'releaser' | 'admin'

export const ROLE_RANK: Record<Role, number> = {
  none: 0,
  viewer: 1,
  editor: 2,
  releaser: 3,
  admin: 4,
}

export const ROLE_LABELS: Record<Role, string> = {
  none: tr('Kein Zugriff'),
  viewer: tr('Nur Lesen (Viewer)'),
  editor: tr('Schreiben (Editor)'),
  releaser: tr('Veröffentlichen (Releaser)'),
  admin: 'Administrator',
}

export function hasRole(current: string | undefined, min: Role): boolean {
  const rank = ROLE_RANK[(current as Role) || 'none'] ?? 0
  return rank >= ROLE_RANK[min]
}

export interface User {
  id: string
  username: string
  display_name: string
  email: string
  role: Role
  is_active: boolean
  restrict_to_assigned_projects: boolean
  must_change_password?: boolean
  created_at: string
  last_login_at?: string
}

export interface MeResponse {
  sso?: boolean
  actor_type: string
  actor_name: string
  global_role: Role
  user?: User
  public_url: string
  using_fallback_key_file?: boolean
}

export interface Project {
  id: string
  slug: string
  name: string
  description: string
  project_type: string
  git_repo_url: string
  git_branch: string
  has_git_token: boolean
  created_by: string
  created_at: string
  updated_at: string
  effective_role?: Role
  release_count?: number
  target_count?: number
  latest_version?: string
  active_version?: string
}

export interface Agent {
  id: string
  name: string
  token_prefix: string
  os: string
  arch: string
  hostname: string
  agent_version: string
  last_seen_at?: string
  is_active: boolean
  online: boolean
  created_at: string
}

export interface Target {
  id: string
  project_id: string
  name: string
  environment: string
  connection_type: 'agent' | 'ssh'
  agent_id?: string
  agent_name?: string
  agent_online: boolean
  ssh_host?: string
  ssh_port?: number
  ssh_user?: string
  ssh_auth_type?: 'key' | 'password'
  has_ssh_secret: boolean
  ssh_host_fingerprint?: string
  strategy: 'symlink' | 'mirror_snapshot' | 'docker_compose'
  deploy_root: string
  shared_paths: string[]
  protected_paths: string[]
  pre_switch_cmd: string
  post_switch_cmd: string
  healthcheck_type: 'none' | 'http' | 'tcp' | 'command'
  healthcheck_target: string
  healthcheck_timeout: number
  healthcheck_retries: number
  healthcheck_insecure_tls?: boolean
  auto_rollback: boolean
  require_web_2fa?: boolean
  keep_releases: number
  compose_file: string
  active_release_id?: string
  active_version_tag?: string
}

export interface ManifestDiff {
  added: { path: string; size: number; sha256: string }[]
  modified: { path: string; old_size: number; new_size: number }[]
  deleted: { path: string; size: number; sha256: string }[]
  unchanged_count: number
}

export interface Release {
  id: string
  project_id: string
  version_tag: string
  status: 'draft' | 'published' | 'archived'
  change_summary: string
  change_note: string
  author_name: string
  author_type: string
  source_type: string
  git_commit?: string
  archive_sha256: string
  archive_size: number
  diff_summary?: ManifestDiff
  total_files: number
  total_bytes: number
  choco_package_id?: string
  choco_package_version?: string
  choco_pushed_at?: string
  choco_pushed_by?: string
  created_at: string
}

export interface Deployment {
  id: string
  project_id: string
  project_slug?: string
  target_id: string
  target_name?: string
  release_id: string
  version_tag?: string
  previous_release_id?: string
  previous_version_tag?: string
  action: 'deploy' | 'restore'
  reason: string
  status: 'pending' | 'running' | 'active' | 'rolled_back' | 'failed'
  triggered_by_name: string
  rolled_back_to_release_id?: string
  pre_snapshot_backup?: string
  drift_files: string[]
  error_message?: string
  logs_text: string
  duration_ms: number
  started_at: string
  finished_at?: string
}

export interface APIToken {
  id: string
  name: string
  token_prefix: string
  role: Role
  project_id?: string
  project_slug?: string
  created_by: string
  last_used_at?: string
  expires_at?: string
  is_active: boolean
  created_at: string
}

export interface AuditLog {
  id: string
  actor_type: string
  actor_name: string
  action: string
  resource_type: string
  resource_id: string
  details: string
  ip_address: string
  created_at: string
}

export interface SMTPSettings {
  enabled: boolean
  host: string
  port: number
  tls_mode: 'starttls' | 'tls' | 'none'
  insecure_skip_verify: boolean
  username: string
  has_password: boolean
  from_address: string
  from_name: string
  delivery_mode?: 'digest' | 'instant'
  digest_interval_hours?: number
  immediate_alert_on_failure?: boolean
  last_digest_sent_at?: string
  notify_welcome_user: boolean
  notify_project_access: boolean
  notify_release_created: boolean
  notify_deployment_result: boolean
  updated_at?: string
}

export interface ChocoRepoSettings {
  enabled: boolean
  repo_url: string
  has_api_key: boolean
  insecure_skip_verify: boolean
  auto_stamp_version: boolean
  updated_at?: string
}

export interface NuspecMetadata {
  id: string
  version: string
  title: string
  authors: string
  owners: string
  summary: string
  description: string
  tags: string
  project_url: string
  nuspec_path: string
  is_prebuilt: boolean
}

export interface ChocoReleaseInfo {
  detected: boolean
  archived?: boolean
  reason?: string
  metadata?: NuspecMetadata
  suggested_version?: string
  already_in_repo?: boolean
  next_patch_version?: string
  auto_stamp?: boolean
  repo_configured: boolean
  repo_url: string
}

export interface SidebarProjectItem {
  id: string
  slug: string
  name: string
  project_type: string
  latest_version?: string
  active_version?: string
}

export interface RecentProjectEdit {
  project_id: string
  slug: string
  name: string
  project_type: string
  version_tag?: string
  edited_by: string
  edited_at: string
}

export interface OnlineUser {
  user_id: string
  username: string
  display_name: string
  role: Role
  ip_address?: string
  last_seen_at: string
}

export interface TrayClientStatus {
  id: string
  token_id: string
  token_name: string
  token_role: Role
  client_kind: 'tray' | 'cli'
  client_version?: string
  client_host?: string
  client_user?: string
  ip_address?: string
  last_seen_at: string
  online: boolean
}

export interface SidebarOverviewResponse {
  projects: SidebarProjectItem[]
  recent_edits: RecentProjectEdit[]
  online_users: OnlineUser[]
  tray_clients: TrayClientStatus[]
}

export interface FileDiff {
  path: string
  is_binary: boolean
  truncated: boolean
  added: number
  deleted: number
  lines: { type: 'hunk' | 'context' | 'add' | 'del'; old_line?: number; new_line?: number; content: string }[]
}

// The app may be served below a path such as /rv. All URLs in the code are written without it.
export const BASE = import.meta.env.BASE_URL.replace(/\/$/, '')
export const withBase = (path: string) => BASE + path
export const stripBase = (path: string) =>
  BASE && (path === BASE || path.startsWith(BASE + '/')) ? path.slice(BASE.length) || '/' : path

export async function apiFetch<T = any>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'ReleaseVault',
  }
  if (!(init?.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json'
  }
  const resp = await fetch(withBase(url), {
    credentials: 'include',
    ...init,
    headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
  })
  const text = await resp.text()
  let data: any = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    // Not an answer of the vault: the login in front of it has expired, a reload leads to the login page
    if (resp.status === 401) window.location.reload()
    data = { error: text }
  }
  if (!resp.ok) {
    throw new Error(tMsg(data?.error) || `HTTP ${resp.status}`)
  }
  return data as T
}

export function fmtDate(iso?: string): string {
  if (!iso) return '–'
  const d = new Date(iso)
  return d.toLocaleString(tr('de-DE'), {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function fmtBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let v = bytes
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

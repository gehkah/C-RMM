import { tr } from './i18n'
// Pure browser-native deterministic .tar.gz + SHA-256 manifest builder
// Allows VibeCoders to select a local project folder directly in Chrome/Edge/Firefox
// without running any CLI commands!

const EMBEDDED_MANIFEST_NAME = '.releasevault-manifest.json'

const DEFAULT_IGNORES = [
  '.git',
  '.git/**',
  '.svn',
  '.svn/**',
  '.hg',
  '.hg/**',
  'node_modules',
  'node_modules/**',
  '__pycache__',
  '__pycache__/**',
  '.DS_Store',
  'Thumbs.db',
  '.releasevault.json',
  '.releasevaultignore',
  EMBEDDED_MANIFEST_NAME,
  '.releasevault-backups',
  '.releasevault-backups/**',
  '.releasevault-state.json',
  '.agents',
  '.agents/**',
  'ANTIGRAVITY_START.md',
  'push_release.ps1',
]

const SECRET_GUARD = [
  '*.key',
  '*.pfx',
  '*.p12',
  '*.pwd',
  'rmm.db',
  'rmm.db-*',
  '*.sqlite',
  '*.sqlite3',
  '.env',
  '.master.key',
]

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
  return new RegExp(`^${escaped}$`)
}

function parseIgnoreText(text: string): string[] {
  const out: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim()
    if (!line || line.startsWith('#') || line.startsWith('!')) continue
    line = line.replace(/^[./]+/, '')
    if (!line) continue
    out.push(line)
    if (line.endsWith('/')) {
      const base = line.replace(/\/+$/, '')
      out.push(base, `${base}/**`)
    }
  }
  return out
}

function matchAny(relPath: string, patterns: string[]): boolean {
  const rel = relPath.replace(/\\/g, '/').replace(/^[./]+/, '')
  if (!rel || rel === '.') return false
  const segments = rel.split('/')

  for (const raw of patterns) {
    const p = raw.trim().replace(/\\/g, '/').replace(/^[./]+/, '').replace(/\/+$/, '')
    if (!p) continue
    if (rel === p || rel.startsWith(`${p}/`)) return true
    if (p.endsWith('/**')) {
      const prefix = p.slice(0, -3)
      if (rel === prefix || rel.startsWith(`${prefix}/`)) return true
    }
    const rx = globToRegExp(p)
    if (rx.test(rel)) return true
    if (!p.includes('/')) {
      for (const seg of segments) {
        if (rx.test(seg)) return true
      }
    }
  }
  return false
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
  const digest = await crypto.subtle.digest('SHA-256', ab)
  const arr = new Uint8Array(digest)
  let hex = ''
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, '0')
  }
  return hex
}

function normalizeRelativeBrowserPath(file: File): string {
  const raw = ((file as any).webkitRelativePath as string | undefined) || file.name
  const norm = raw.replace(/\\/g, '/').replace(/^\/+/, '')
  const slashIdx = norm.indexOf('/')
  // Strip top-level selected folder name (e.g. "website/index.php" -> "index.php")
  return slashIdx >= 0 ? norm.slice(slashIdx + 1) : norm
}

function writeAscii(buf: Uint8Array, offset: number, maxLen: number, str: string) {
  const bytes = new TextEncoder().encode(str)
  buf.set(bytes.subarray(0, maxLen), offset)
}

function writeOctal(buf: Uint8Array, offset: number, fieldLen: number, val: number) {
  const digits = fieldLen - 1
  let oct = Math.max(0, Math.floor(val)).toString(8)
  if (oct.length > digits) oct = oct.slice(-digits)
  oct = oct.padStart(digits, '0')
  writeAscii(buf, offset, digits, oct)
  buf[offset + digits] = 0
}

function buildSingleTarHeader(name: string, size: number, mode: number, mtimeSec: number, typeFlagChar: string): Uint8Array {
  const block = new Uint8Array(512)
  writeAscii(block, 0, 100, name)
  writeOctal(block, 100, 8, mode)
  writeOctal(block, 108, 8, 0)
  writeOctal(block, 116, 8, 0)
  writeOctal(block, 124, 12, size)
  writeOctal(block, 136, 12, mtimeSec)
  for (let i = 148; i < 156; i++) block[i] = 32 // space
  block[156] = typeFlagChar.charCodeAt(0)
  writeAscii(block, 257, 6, 'ustar')
  block[263] = 48 // '0'
  block[264] = 48 // '0'

  let sum = 0
  for (let i = 0; i < 512; i++) sum += block[i]
  const octSum = sum.toString(8).padStart(6, '0')
  writeAscii(block, 148, 6, octSum)
  block[154] = 0
  block[155] = 32
  return block
}

function appendTarEntry(chunks: Uint8Array[], name: string, content: Uint8Array, mode: number, mtimeSec: number) {
  const nameBytes = new TextEncoder().encode(name)
  if (nameBytes.length > 100) {
    const longPayload = new Uint8Array(nameBytes.length + 1)
    longPayload.set(nameBytes, 0)
    chunks.push(buildSingleTarHeader('././@LongLink', longPayload.length, 0, 0, 'L'))
    chunks.push(longPayload)
    const remLong = longPayload.length % 512
    if (remLong !== 0) chunks.push(new Uint8Array(512 - remLong))
  }
  const shortName = nameBytes.length > 100 ? new TextDecoder().decode(nameBytes.subarray(0, 100)) : name
  chunks.push(buildSingleTarHeader(shortName, content.length, mode, mtimeSec, '0'))
  chunks.push(content)
  const rem = content.length % 512
  if (rem !== 0) chunks.push(new Uint8Array(512 - rem))
}

export interface PackedFolderResult {
  archiveFile: File
  totalFiles: number
  totalBytes: number
  rootHash: string
  detectedProjectSlug?: string
}

export async function packBrowserDirectoryToTarGz(fileList: FileList | File[]): Promise<PackedFolderResult> {
  const rawFiles = Array.from(fileList)
  if (rawFiles.length === 0) {
    throw new Error(tr('Der ausgewählte Ordner enthält keine Dateien.'))
  }

  const patterns = [...DEFAULT_IGNORES]
  let detectedProjectSlug: string | undefined

  // Pass 1: Read .gitignore, .releasevaultignore & .releasevault.json if present at root
  for (const f of rawFiles) {
    const rel = normalizeRelativeBrowserPath(f)
    if (rel === '.gitignore' || rel === '.releasevaultignore') {
      patterns.push(...parseIgnoreText(await f.text()))
    } else if (rel === '.releasevault.json') {
      try {
        const parsed = JSON.parse(await f.text())
        if (parsed?.project) detectedProjectSlug = String(parsed.project)
        if (Array.isArray(parsed?.ignore)) {
          patterns.push(...parsed.ignore.map(String))
        }
      } catch {
        // ignore malformed json
      }
    }
  }

  interface EntryData {
    path: string
    size: number
    sha256: string
    mode: number
    mtimeSec: number
    bytes: Uint8Array
  }

  const entries: EntryData[] = []
  let totalBytes = 0

  for (const f of rawFiles) {
    const rel = normalizeRelativeBrowserPath(f)
    if (!rel || matchAny(rel, patterns)) continue

    if (matchAny(rel, SECRET_GUARD)) {
      throw new Error(
        tr`Sicherheits-Stopp: Sensible Datei "${rel}" im Ordner gefunden! Bitte in .releasevaultignore ausschliessen, bevor hochgeladen wird.`,
      )
    }

    const buf = new Uint8Array(await f.arrayBuffer())
    const sha = await sha256Hex(buf)
    const isExec = rel.endsWith('.sh') || rel.endsWith('.py')
    entries.push({
      path: rel,
      size: buf.byteLength,
      sha256: sha,
      mode: isExec ? 0o755 : 0o644,
      mtimeSec: Math.floor((f.lastModified || Date.now()) / 1000),
      bytes: buf,
    })
    totalBytes += buf.byteLength
  }

  if (entries.length === 0) {
    throw new Error(tr('Nach Anwendung von .releasevaultignore blieben keine Dateien zum Hochladen übrig.'))
  }

  // Exact ASCII byte-order sort matching Go's `files[i].Path < files[j].Path`
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))

  const rootLines = entries.map((e) => `F:${e.path}:${e.size}:${e.sha256}\n`).join('')
  const rootHash = await sha256Hex(new TextEncoder().encode(rootLines))

  const manifestObj = {
    schema_version: '1',
    created_at: new Date().toISOString(),
    root_hash: rootHash,
    total_files: entries.length,
    total_bytes: totalBytes,
    files: entries.map((e) => ({
      path: e.path,
      size: e.size,
      sha256: e.sha256,
      mode: e.mode,
    })),
  }
  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifestObj))

  const tarChunks: Uint8Array[] = []
  appendTarEntry(tarChunks, EMBEDDED_MANIFEST_NAME, manifestBytes, 0o644, 0)
  for (const e of entries) {
    appendTarEntry(tarChunks, e.path, e.bytes, e.mode, e.mtimeSec)
  }
  // End-of-archive marker (two 512B zero blocks)
  tarChunks.push(new Uint8Array(1024))

  const tarBlob = new Blob(tarChunks as unknown as BlobPart[], { type: 'application/x-tar' })
  if (typeof CompressionStream === 'undefined') {
    throw new Error(tr('Dein Browser unterstützt kein CompressionStream("gzip") – bitte aktuellen Chrome/Edge nutzen.'))
  }
  const gzStream = tarBlob.stream().pipeThrough(new CompressionStream('gzip'))
  const gzBlob = await new Response(gzStream).blob()
  const archiveFile = new File([gzBlob], 'workspace-upload.tar.gz', { type: 'application/gzip' })

  return {
    archiveFile,
    totalFiles: entries.length,
    totalBytes,
    rootHash,
    detectedProjectSlug,
  }
}

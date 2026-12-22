const state = {
    rmmTargets: [],
    profiles: [],
    hosts: [],
    isos: [],
    bundles: [],
    categories: [],
    settings: {},
    activeWinpeIsoId: "",
    selectedProfilePkgs: new Set(["crmm-agent"]),
    previewData: { logs: "", xml: "", ps1: "", current: "logs" },
};

function getRmmTargetById(id) {
    if (id != null && id !== "") {
        const found = state.rmmTargets.find(t => String(t.id) === String(id));
        if (found) return found;
    }
    return state.rmmTargets.find(t => t.is_default) || state.rmmTargets[0] || null;
}

function populateRmmTargetSelects() {
    const opts = state.rmmTargets.map(t =>
        `<option value="${t.id}">${esc(t.name)} (${esc(t.choco_repo_id)})</option>`
    ).join("");
    for (const selId of ["pm-rmm_target_id", "cat-rmm-select"]) {
        const el = document.getElementById(selId);
        if (!el) continue;
        const prev = el.value;
        el.innerHTML = opts;
        if (prev && state.rmmTargets.some(t => String(t.id) === String(prev))) {
            el.value = prev;
        } else {
            const def = getRmmTargetById(null);
            if (def) el.value = String(def.id);
        }
    }
}

function parseSiteEntry(raw) {
    const s = String(raw || "").trim();
    const pipeIdx = s.indexOf("|");
    if (pipeIdx >= 0) {
        const label = s.slice(0, pipeIdx).trim();
        const key = s.slice(pipeIdx + 1).trim();
        return { label: label || key, key: key || label };
    }
    return { label: s, key: s };
}

function formatSiteKeyLabel(siteKey, rmmTargetId = null) {
    const k = String(siteKey || "").trim();
    if (!k) return "--";
    const target = getRmmTargetById(rmmTargetId);
    const list = (target && Array.isArray(target.known_site_keys_list)) ? target.known_site_keys_list : [];
    for (const raw of list) {
        const p = parseSiteEntry(raw);
        if (p.key === k) {
            return p.label !== p.key ? `${p.label} (${p.key})` : p.key;
        }
    }
    return k;
}

function populateSiteKeyDropdown(selectId, customId, rmmTargetId, currentVal = "", allowInherit = false) {
    const sel = document.getElementById(selectId);
    const customEl = document.getElementById(customId);
    if (!sel || !customEl) return;

    const target = getRmmTargetById(rmmTargetId);
    const rawSites = (target && Array.isArray(target.known_site_keys_list)) ? target.known_site_keys_list : [];
    const parsedSites = rawSites.map(parseSiteEntry).filter(x => x.key);

    let html = "";
    if (allowInherit) {
        html += `<option value="">— Standort aus Profil übernehmen —</option>`;
    } else if (parsedSites.length === 0) {
        html += `<option value="">— Kein Standort gewählt —</option>`;
    }
    html += parsedSites.map(s => {
        const text = s.label !== s.key ? `${s.label} (${s.key})` : s.key;
        return `<option value="${esc(s.key)}">${esc(text)}</option>`;
    }).join("");
    html += `<option value="__CUSTOM__">✏️ Eigener / anderer Standort...</option>`;
    sel.innerHTML = html;

    const trimmed = parseSiteEntry(currentVal).key;
    if (!trimmed) {
        if (allowInherit) {
            sel.value = "";
        } else if (parsedSites.length > 0) {
            sel.value = parsedSites[0].key;
        } else {
            sel.value = "";
        }
        customEl.style.display = "none";
        customEl.value = "";
    } else if (parsedSites.some(s => s.key === trimmed)) {
        sel.value = trimmed;
        customEl.style.display = "none";
        customEl.value = "";
    } else {
        sel.value = "__CUSTOM__";
        customEl.style.display = "block";
        customEl.value = trimmed;
    }
}

function toggleCustomSiteKeyInput(selectId, customId) {
    const sel = document.getElementById(selectId);
    const customEl = document.getElementById(customId);
    if (!sel || !customEl) return;
    const isCustom = sel.value === "__CUSTOM__";
    customEl.style.display = isCustom ? "block" : "none";
    if (isCustom) customEl.focus();
}

function readSiteKeyDropdown(selectId, customId) {
    const sel = document.getElementById(selectId);
    const customEl = document.getElementById(customId);
    if (!sel) return "";
    if (sel.value === "__CUSTOM__") {
        return (customEl ? customEl.value : "").trim();
    }
    return (sel.value || "").trim();
}

function esc(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function toast(msg, isError = false) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.style.borderColor = isError ? "var(--danger)" : "var(--accent)";
    el.style.display = "block";
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(() => { el.style.display = "none"; }, 4200);
}

async function api(path, opts = {}) {
    const res = await fetch(path, {
        headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "WindowsStager",
            ...(opts.headers || {}),
        },
        ...opts,
    });
    if (!res.ok) {
        let errText = `HTTP ${res.status}`;
        try {
            const j = await res.json();
            errText = j.detail || j.error || errText;
        } catch {}
        throw new Error(errText);
    }
    return res.json();
}

function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === `tab-${tabName}`));
    if (tabName === "catalog") loadCatalogView();
    if (tabName === "isos") { loadIsos(); loadDrivers(); }
    if (tabName === "settings") { loadRmmTargets(); loadSettingsForm(); }
}

function openModal(id) { document.getElementById(id).classList.add("open"); }
function closeModal(id) { document.getElementById(id).classList.remove("open"); }

// =====================================================================
// Dashboard & Live Polling
// =====================================================================
async function refreshDashboard() {
    try {
        const d = await api("/api/dashboard");
        state.settings = d.settings || {};
        if (Array.isArray(d.rmm_targets)) {
            state.rmmTargets = d.rmm_targets;
            populateRmmTargetSelects();
        }
        const pxeEl = document.getElementById("pill-pxe");
        if (d.health.iso_scan && d.health.iso_scan.running) {
            pxeEl.className = "pill info";
            pxeEl.textContent = "⏳ ISO-Scan / Entpacken läuft...";
        } else if (d.health.secureboot_pxe_ready) {
            pxeEl.className = "pill ok";
            pxeEl.textContent = "🛡️ Secure-Boot PXE: Bereit";
        } else {
            pxeEl.className = "pill warn";
            pxeEl.textContent = "🛡️ Secure-Boot PXE: Bitte ISO aktivieren";
        }

        const dhcpEl = document.getElementById("pill-dhcp");
        dhcpEl.className = d.health.dnsmasq_running ? "pill ok" : "pill info";
        dhcpEl.textContent = `📡 ProxyDHCP: ${d.health.server_ip || "--"}`;

        const defTarget = getRmmTargetById(null);
        const chocoEl = document.getElementById("pill-choco");
        if (state.rmmTargets.length > 1) {
            const summary = state.rmmTargets.map(t => `${t.choco_repo_id}: ${t.catalog_count || 0}`).join(" · ");
            chocoEl.textContent = `📦 ${summary}`;
        } else {
            const repoLabel = defTarget ? defTarget.choco_repo_id : "RMM";
            chocoEl.textContent = `📦 ${repoLabel}: ${d.catalog.total_packages} Pakete`;
        }

        const baseRmmUrl = (defTarget && defTarget.choco_base_url) || d.settings.choco_base_url || "";
        const rmmUrl = baseRmmUrl.replace(/\/$/, "") + "/result.html";
        document.getElementById("btn-open-rmm").href = rmmUrl;

        const waiting = d.counts.hosts_waiting || 0;
        const badge = document.getElementById("waiting-badge");
        const banner = document.getElementById("waiting-banner");
        if (waiting > 0) {
            badge.style.display = "inline-block";
            badge.textContent = waiting;
            banner.style.display = "flex";
            document.getElementById("waiting-banner-text").textContent =
                `${waiting} Gerät(e) in WinPE bereit – wähle ein Profil (Win11 / Server 2022) und klicke auf [⚡ Jetzt Stagen].`;
        } else {
            badge.style.display = "none";
            banner.style.display = "none";
        }
    } catch {}
}

// =====================================================================
// Hosts & Live-Staging Table
// =====================================================================
const STATUS_LABELS = {
    winpe_ready: "⏳ In WinPE bereit",
    countdown_pending: "⏱️ Auto-Countdown",
    armed: "🎯 Scharfgeschaltet",
    installing_os: "💿 Windows Setup",
    provisioning_choco: "📦 Choco & RMM",
    completed: "✅ Abgeschlossen",
    failed: "❌ Fehler",
    discovered: "💤 Erfasst",
};

async function loadHosts() {
    const data = await api("/api/hosts");
    state.hosts = data.hosts || [];
    const tbody = document.getElementById("hosts-tbody");
    if (state.hosts.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:26px; color:var(--text-muted);">
            Noch keine Zielgeräte erfasst. Starte einen PC/Server per UEFI PXE (Secure Boot AN) oder klicke oben auf <b>+ Gerät per MAC vorab erfassen</b>.
        </td></tr>`;
        return;
    }

    tbody.innerHTML = state.hosts.map(h => {
        const stLabel = STATUS_LABELS[h.status] || h.status;
        const sk = h.site_key_override || h.profile_site_key || "";
        const skLabel = formatSiteKeyLabel(sk, h.profile_rmm_target_id);
        const pct = Math.max(0, Math.min(100, Number(h.progress_pct || 0)));
        const armBtn = h.armed
            ? `<button class="btn btn-sm btn-warning" onclick="toggleArmHost(${h.id}, 0)">🛑 Entschärfen</button>`
            : `<button class="btn btn-sm btn-success" onclick="toggleArmHost(${h.id}, 1)">⚡ Jetzt Stagen</button>`;
        const secTag = h.has_preserved_secret ? ` <span class="chip mandatory" title="Bestehendes X-Host-Secret hinterlegt (Re-Staging)">🔑 Secret</span>` : "";

        return `<tr>
            <td>
                <div class="mono" style="font-weight:700; color:var(--accent);">${esc(h.mac)}</div>
                <div class="hint mono">${esc(h.ip_address || "noch keine IP")}</div>
            </td>
            <td>
                <div style="font-weight:700;">${esc(h.hostname || "--")}${secTag}</div>
                ${(h.extra_packages && h.extra_packages.length) ? `<div class="hint">+ ${esc(h.extra_packages.join(", "))}</div>` : ""}
            </td>
            <td><span class="chip">📍 ${esc(skLabel)}</span></td>
            <td>
                <div>${esc(h.profile_name || "Standard-Profil")}</div>
                ${h.rmm_target_name ? `<div class="hint">🎯 ${esc(h.rmm_target_name)}</div>` : ""}
            </td>
            <td>
                <span class="status-badge st-${esc(h.status)}">${esc(stLabel)}</span>
                <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
                <div class="hint" style="margin-top:3px; max-width:280px;">${esc(h.status_message || "")}</div>
            </td>
            <td class="hint">${esc(h.last_seen_at)}</td>
            <td>
                <div style="display:flex; gap:6px; flex-wrap:wrap;">
                    ${armBtn}
                    <button class="btn btn-sm" onclick="openHostModal(${h.id})">✏️</button>
                    <button class="btn btn-sm" onclick="openPreviewModal(${h.id})" title="autounattend.xml, PowerShell & Live-Logs">👁️ XML/Log</button>
                    <button class="btn btn-sm btn-danger" onclick="deleteHost(${h.id})">🗑️</button>
                </div>
            </td>
        </tr>`;
    }).join("");
}

function populateProfileSelects() {
    const opts = state.profiles.map(p => {
        const osTxt = p.os_family === "srv2022" ? "Server 2022" : "Win11";
        const rmmTxt = p.rmm_choco_repo_id || p.rmm_target_name || "";
        return `<option value="${p.id}">${esc(p.name)} (${rmmTxt ? esc(rmmTxt) + " · " : ""}${osTxt})</option>`;
    }).join("");
    document.getElementById("hm-profile_id").innerHTML = opts;
    document.getElementById("set-default_profile_id").innerHTML = opts;
}

function onHostProfileChange() {
    const profId = Number(document.getElementById("hm-profile_id").value);
    const prof = state.profiles.find(p => p.id === profId);
    const currentSk = readSiteKeyDropdown("hm-site_key_select", "hm-site_key_custom");
    populateSiteKeyDropdown("hm-site_key_select", "hm-site_key_custom", prof ? prof.rmm_target_id : null, currentSk, true);
}

function onHostSiteKeySelectChange() {
    toggleCustomSiteKeyInput("hm-site_key_select", "hm-site_key_custom");
}

function openHostModal(hostId = null) {
    populateProfileSelects();
    const h = hostId ? state.hosts.find(x => x.id === hostId) : null;
    document.getElementById("host-modal-title").textContent = h ? `📡 Zielgerät bearbeiten (${h.mac})` : "📡 Zielgerät per MAC vorab erfassen";
    document.getElementById("hm-mac").value = h ? h.mac : "";
    document.getElementById("hm-mac").readOnly = Boolean(h);
    document.getElementById("hm-hostname").value = h ? h.hostname : "";
    const chosenProfId = h && h.profile_id ? h.profile_id : (state.profiles[0]?.id || "");
    document.getElementById("hm-profile_id").value = chosenProfId;
    const chosenProf = state.profiles.find(p => String(p.id) === String(chosenProfId));
    populateSiteKeyDropdown(
        "hm-site_key_select",
        "hm-site_key_custom",
        chosenProf ? chosenProf.rmm_target_id : null,
        h ? (h.site_key_override || "") : "",
        true
    );
    document.getElementById("hm-extra_packages").value = h && h.extra_packages ? h.extra_packages.join(" ") : "";
    const secretInput = document.getElementById("hm-preserved_secret");
    secretInput.value = "";
    secretInput.placeholder = h && h.has_preserved_secret
        ? "•••••••• (Secret hinterlegt – leer lassen zum Behalten oder neues eingeben)"
        : "Leer lassen bei Neugerät (oder Secret aus HKLM\\SOFTWARE\\CRMM eintragen gegen 401-Konflikt)";
    const clearSecWrap = document.getElementById("hm-clear-secret-wrap");
    const clearSecCb = document.getElementById("hm-clear_preserved_secret");
    if (clearSecWrap && clearSecCb) {
        clearSecCb.checked = false;
        clearSecWrap.style.display = h && h.has_preserved_secret ? "flex" : "none";
    }
    // WICHTIG: Niemals automatisch scharfschalten beim Bearbeiten eines wartenden (winpe_ready) Hosts!
    document.getElementById("hm-armed").checked = h ? Boolean(h.armed) : false;
    openModal("host-modal");
}

async function saveHostModal() {
    const extraRaw = document.getElementById("hm-extra_packages").value.trim();
    const extraList = extraRaw ? extraRaw.split(/[\s,]+/).filter(Boolean) : [];
    const clearSecCb = document.getElementById("hm-clear_preserved_secret");
    const payload = {
        mac: document.getElementById("hm-mac").value.trim(),
        hostname: document.getElementById("hm-hostname").value.trim(),
        profile_id: Number(document.getElementById("hm-profile_id").value) || null,
        site_key_override: readSiteKeyDropdown("hm-site_key_select", "hm-site_key_custom"),
        extra_packages: extraList,
        preserved_host_secret: document.getElementById("hm-preserved_secret").value.trim(),
        clear_preserved_secret: Boolean(clearSecCb && clearSecCb.checked),
        armed: document.getElementById("hm-armed").checked ? 1 : 0,
    };
    try {
        await api("/api/hosts", { method: "POST", body: JSON.stringify(payload) });
        closeModal("host-modal");
        toast("Zielgerät gespeichert!");
        await loadHosts();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function toggleArmHost(hostId, armVal) {
    try {
        await api(`/api/hosts/${hostId}/arm`, { method: "POST", body: JSON.stringify({ armed: armVal }) });
        toast(armVal ? "⚡ Gerät freigegeben! WinPE startet das Setup automatisch." : "🛑 Staging-Freigabe gestoppt.");
        await loadHosts();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function deleteHost(hostId) {
    if (!confirm("Dieses Zielgerät wirklich aus der Staging-Liste entfernen?")) return;
    await api(`/api/hosts/${hostId}`, { method: "DELETE" });
    await loadHosts();
    await refreshDashboard();
}

async function openPreviewModal(hostId) {
    try {
        const host = state.hosts.find(x => x.id === hostId);
        const data = await api(`/api/hosts/${hostId}/preview`);
        state.previewData.logs = (host && host.logs_text) ? host.logs_text : "Noch keine Live-Logeinträge vorhanden.";
        state.previewData.xml = data.autounattend_xml;
        state.previewData.ps1 = data.poststage_ps1;
        document.getElementById("preview-modal-title").textContent = `👁️ Vorschau & Logs: ${data.hostname} (${host?.mac || ""})`;
        showPreviewPane("logs");
        openModal("preview-modal");
    } catch (e) {
        toast(e.message, true);
    }
}

function showPreviewPane(which) {
    state.previewData.current = which;
    document.getElementById("preview-content").textContent = state.previewData[which] || "";
}

async function copyCurrentPreview() {
    const txt = state.previewData[state.previewData.current] || "";
    await navigator.clipboard.writeText(txt);
    toast("📋 In Zwischenablage kopiert!");
}

// =====================================================================
// Staging Profiles & Package Picker
// =====================================================================
async function loadProfiles() {
    const data = await api("/api/profiles");
    state.profiles = data.profiles || [];
    populateProfileSelects();

    const grid = document.getElementById("profiles-grid");
    grid.innerHTML = state.profiles.map(p => {
        const osBadge = p.os_family === "srv2022"
            ? `<span class="chip os-srv2022">🖥️ Server 2022 (Index ${p.wim_index})</span>`
            : `<span class="chip os-win11">💻 Windows 11 (Index ${p.wim_index})</span>`;
        const pkgsHtml = (p.packages || []).map(pkg =>
            `<span class="chip ${pkg.toLowerCase() === "crmm-agent" ? "mandatory" : ""}">${pkg.toLowerCase() === "crmm-agent" ? "🔒 " : ""}${esc(pkg)}</span>`
        ).join("");
        return `<div class="profile-card">
            <div>
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:8px;">
                    <strong style="font-size:0.96rem; color:var(--accent);">${esc(p.name)}</strong>
                    ${osBadge}
                </div>
                <div class="hint" style="margin-bottom:10px;">${esc(p.description || "")}</div>
                <div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:10px;">
                    <span class="chip mandatory">🎯 ${esc(p.rmm_target_name || "Standard RMM")}</span>
                    <span class="chip">📍 ${esc(formatSiteKeyLabel(p.site_key, p.rmm_target_id))}</span>
                    <span class="chip">🌐 ${esc(p.locale)}</span>
                    <span class="chip">👤 ${esc(p.local_admin_user)}</span>
                    <span class="chip">${p.join_mode === "domain" ? "🏢 AD: " + esc(p.domain_name) : "🏠 Workgroup"}</span>
                    ${p.debloat_win11 ? `<span class="chip">🧹 Debloat/O365</span>` : ""}
                    ${p.classic_context_menu ? `<span class="chip">🖱️ Classic Menü</span>` : ""}
                    ${p.taskbar_align_left ? `<span class="chip">⬅️ Taskleiste links</span>` : ""}
                    ${p.taskbar_minimal_pins ? `<span class="chip">📌 Explorer+Browser</span>` : ""}
                    ${p.always_on ? `<span class="chip">⚡ 24/7</span>` : ""}
                    ${p.enforce_settings ? `<span class="chip">🔒 Erzwungen</span>` : ""}
                    ${p.autologon_enabled ? `<span class="chip">🔑 Auto-Logon: ${esc(p.autologon_domain ? p.autologon_domain + "\\" : "")}${esc(p.autologon_user || (p.os_family === "srv2022" ? "Administrator" : p.local_admin_user))}</span>` : ""}
                </div>
                <div class="hint" style="margin-bottom:5px;">Integrierte <code>${esc(p.rmm_choco_repo_id || "RMM")}</code> Pakete (${p.packages.length}):</div>
                <div class="chip-list">${pkgsHtml}</div>
            </div>
            <div style="display:flex; justify-content:flex-end; gap:8px; border-top:1px solid var(--border); padding-top:10px;">
                <button class="btn btn-sm" onclick="openProfileModal(${p.id})">✏️ Bearbeiten &amp; Pakete wählen</button>
                <button class="btn btn-sm btn-danger" onclick="deleteProfile(${p.id})">🗑️</button>
            </div>
        </div>`;
    }).join("");
}

function toggleAutologonFields() {
    const on = document.getElementById("pm-autologon_enabled").checked;
    document.getElementById("pm-autologon-box").style.display = on ? "block" : "none";
}

function onProfileOsFamilyChange() {
    const fam = document.getElementById("pm-os_family").value;
    if (!document.getElementById("pm-id").value) {
        if (fam === "srv2022") {
            document.getElementById("pm-wim_index").value = 2;
            document.getElementById("pm-edition_name").value = "Windows Server 2022 Standard (Desktop Experience)";
            document.getElementById("pm-driver_folder").value = "srv2022";
            document.getElementById("pm-local_admin_user").value = "Administrator";
            document.getElementById("pm-debloat_win11").checked = false;
            document.getElementById("pm-classic_context_menu").checked = false;
            document.getElementById("pm-taskbar_align_left").checked = false;
            document.getElementById("pm-taskbar_minimal_pins").checked = false;
            document.getElementById("pm-enforce_settings").checked = false;
        } else {
            document.getElementById("pm-wim_index").value = 5;
            document.getElementById("pm-edition_name").value = "Windows 11 Pro";
            document.getElementById("pm-driver_folder").value = "win11";
            document.getElementById("pm-local_admin_user").value = "localadmin";
            document.getElementById("pm-debloat_win11").checked = true;
            document.getElementById("pm-classic_context_menu").checked = true;
            document.getElementById("pm-taskbar_align_left").checked = true;
            document.getElementById("pm-taskbar_minimal_pins").checked = true;
        }
    }
}

function onProfileIsoChange() {
    const isoId = Number(document.getElementById("pm-iso_id").value);
    const iso = state.isos.find(i => i.id === isoId);
    const hint = document.getElementById("pm-edition-hint");
    if (iso && iso.editions && iso.editions.length > 0) {
        hint.textContent = "Verfügbare Editionen im ISO: " + iso.editions.map(e => {
            const langTag = e.default_language ? ` (${e.default_language})` : "";
            return `[${e.index}] ${e.name}${langTag}`;
        }).join(" | ");
    } else {
        hint.textContent = "Typisch: Win11 Pro = Index 6 (oder 1), Server 2022 Std Desktop = Index 2";
    }
}

function toggleDomainFields() {
    const isDom = document.getElementById("pm-join_mode").value === "domain";
    document.getElementById("pm-domain-box").style.display = isDom ? "block" : "none";
}

function renderSelectedProfileChips() {
    state.selectedProfilePkgs.add("crmm-agent");
    const arr = Array.from(state.selectedProfilePkgs);
    document.getElementById("pm-pkg-count").textContent = arr.length;
    document.getElementById("pm-selected-chips").innerHTML = arr.map(pkg => {
        if (pkg.toLowerCase() === "crmm-agent") {
            return `<span class="chip mandatory" title="Pflicht-Agent für RMM">🔒 crmm-agent (Pflicht)</span>`;
        }
        return `<span class="chip" style="cursor:pointer;" onclick="toggleProfilePkg('${esc(pkg)}')" title="Klicken zum Entfernen">${esc(pkg)} ✕</span>`;
    }).join("");
}

function toggleProfilePkg(pkgId) {
    if (pkgId.toLowerCase() === "crmm-agent") return;
    if (state.selectedProfilePkgs.has(pkgId)) {
        state.selectedProfilePkgs.delete(pkgId);
    } else {
        state.selectedProfilePkgs.add(pkgId);
    }
    renderSelectedProfileChips();
    loadProfilePicker();
}

function applyBundleToProfile(bundleId) {
    const b = state.bundles.find(x => x.id === bundleId);
    if (!b) return;
    (b.packages || []).forEach(p => state.selectedProfilePkgs.add(p));
    renderSelectedProfileChips();
    loadProfilePicker();
    toast(`Bundle "${b.name}" hinzugefügt!`);
}

async function loadProfilePicker() {
    const q = document.getElementById("pm-pkg-search").value.trim();
    const cat = document.getElementById("pm-pkg-cat").value;
    const rmmEl = document.getElementById("pm-rmm_target_id");
    const rmmId = rmmEl ? rmmEl.value : "";
    const rmmParam = rmmId ? `&rmm_target_id=${encodeURIComponent(rmmId)}` : "";
    const data = await api(`/api/catalog?q=${encodeURIComponent(q)}&category=${encodeURIComponent(cat)}&limit=120${rmmParam}`);
    populateCategorySelects(data.categories || []);

    const grid = document.getElementById("pm-pkg-grid");
    grid.innerHTML = (data.items || []).map(item => {
        const isSel = state.selectedProfilePkgs.has(item.id) || item.id.toLowerCase() === "crmm-agent";
        const sizeTxt = item.size_mb > 0 ? `${item.size_mb.toFixed(1)} MB` : "";
        return `<div class="pkg-item ${isSel ? "selected" : ""}" onclick="toggleProfilePkg('${esc(item.id)}')">
            <div class="pkg-item-top">
                <span class="pkg-id">${isSel ? "✅ " : "+ "}${esc(item.id)}</span>
                <span class="pkg-ver">${esc(item.version)} ${sizeTxt ? "· " + sizeTxt : ""}</span>
            </div>
            <div class="pkg-cat">${esc(item.category)}</div>
            <div class="pkg-desc">${esc(item.description || item.name)}</div>
        </div>`;
    }).join("");
}

let _pickerTimer = null;
function debouncedLoadProfilePicker() {
    clearTimeout(_pickerTimer);
    _pickerTimer = setTimeout(loadProfilePicker, 200);
}

function onProfileRmmChange() {
    const rmmId = document.getElementById("pm-rmm_target_id").value;
    const target = getRmmTargetById(rmmId);
    const firstSite = (target && target.known_site_keys_list && target.known_site_keys_list[0]) || "";
    populateSiteKeyDropdown("pm-site_key_select", "pm-site_key_custom", rmmId, firstSite, false);
    document.getElementById("pm-pkg-cat").value = "";
    loadProfilePicker();
}

function onProfileSiteKeySelectChange() {
    toggleCustomSiteKeyInput("pm-site_key_select", "pm-site_key_custom");
}

async function openProfileModal(profileId = null) {
    if (state.rmmTargets.length === 0) await loadRmmTargets();
    await loadIsos();
    await loadBundles();
    populateRmmTargetSelects();
    const isoOpts = `<option value="">Automatisch passendes extrahiertes ISO wählen</option>` +
        state.isos.map(i => `<option value="${i.id}">${esc(i.filename)}</option>`).join("");
    document.getElementById("pm-iso_id").innerHTML = isoOpts;

    document.getElementById("pm-bundle-buttons").innerHTML = state.bundles.map(b =>
        `<button type="button" class="btn btn-sm" onclick="applyBundleToProfile(${b.id})">+ 🎁 ${esc(b.name)}</button>`
    ).join("");

    const p = profileId ? state.profiles.find(x => x.id === profileId) : null;
    const defRmm = getRmmTargetById(p ? p.rmm_target_id : null);
    const chosenRmmId = defRmm ? String(defRmm.id) : "";

    document.getElementById("profile-modal-title").textContent = p ? `📋 Profil bearbeiten: ${p.name}` : "📋 Neues Staging-Profil erstellen";
    document.getElementById("pm-id").value = p ? p.id : "";
    document.getElementById("pm-name").value = p ? p.name : "";
    document.getElementById("pm-os_family").value = p ? p.os_family : "win11";
    document.getElementById("pm-rmm_target_id").value = chosenRmmId;
    document.getElementById("pm-description").value = p ? p.description : "";
    document.getElementById("pm-iso_id").value = p && p.iso_id ? p.iso_id : "";
    document.getElementById("pm-wim_index").value = p ? p.wim_index : 5;
    document.getElementById("pm-edition_name").value = p ? p.edition_name : "Windows 11 Pro";
    populateSiteKeyDropdown(
        "pm-site_key_select",
        "pm-site_key_custom",
        chosenRmmId,
        p ? p.site_key : ((defRmm && defRmm.known_site_keys_list && defRmm.known_site_keys_list[0]) || ""),
        false
    );
    document.getElementById("pm-locale").value = p ? p.locale : "de-CH";
    const uiLangEl = document.getElementById("pm-ui_language");
    if (uiLangEl) uiLangEl.value = p ? (p.ui_language || "") : "";
    document.getElementById("pm-keyboard").value = p ? p.keyboard : "0807:00000807";
    document.getElementById("pm-target_disk_id").value = p ? p.target_disk_id : 0;
    document.getElementById("pm-driver_folder").value = p ? p.driver_folder : "win11";
    document.getElementById("pm-local_admin_user").value = p ? p.local_admin_user : "localadmin";
    const adminPwdEl = document.getElementById("pm-local_admin_password");
    adminPwdEl.value = "";
    adminPwdEl.placeholder = p && p.has_admin_password
        ? "•••••••• (bereits gesetzt – leer lassen zum Behalten)"
        : "Starkes lokales Admin-Passwort eingeben *";
    document.getElementById("pm-join_mode").value = p ? p.join_mode : "workgroup";
    document.getElementById("pm-domain_name").value = p ? p.domain_name : "";
    document.getElementById("pm-domain_ou").value = p ? p.domain_ou : "";
    document.getElementById("pm-domain_user").value = p ? p.domain_user : "";
    const domPwdEl = document.getElementById("pm-domain_password");
    domPwdEl.value = "";
    domPwdEl.placeholder = p && p.has_domain_password
        ? "•••••••• (bereits gesetzt – leer lassen zum Behalten)"
        : "Domain-Join Passwort eingeben";
    const clearDomWrap = document.getElementById("pm-clear-dompwd-wrap");
    const clearDomCb = document.getElementById("pm-clear_domain_password");
    if (clearDomWrap && clearDomCb) {
        clearDomCb.checked = false;
        clearDomWrap.style.display = p && p.has_domain_password ? "flex" : "none";
    }
    document.getElementById("pm-enable_rdp").checked = p ? Boolean(p.enable_rdp) : true;
    document.getElementById("pm-enable_icmp").checked = p ? Boolean(p.enable_icmp_ping) : true;
    document.getElementById("pm-always_on").checked = p ? Boolean(p.always_on) : false;
    document.getElementById("pm-win_updates").checked = p ? Boolean(p.install_windows_updates) : false;
    document.getElementById("pm-bypass_hw").checked = p ? Boolean(p.bypass_win11_hw_checks) : false;
    const isWin11Def = !p || p.os_family !== "srv2022";
    document.getElementById("pm-debloat_win11").checked = p ? Boolean(p.debloat_win11) : isWin11Def;
    document.getElementById("pm-classic_context_menu").checked = p ? Boolean(p.classic_context_menu) : isWin11Def;
    document.getElementById("pm-taskbar_align_left").checked = p ? Boolean(p.taskbar_align_left) : isWin11Def;
    document.getElementById("pm-taskbar_minimal_pins").checked = p ? Boolean(p.taskbar_minimal_pins) : isWin11Def;
    document.getElementById("pm-enforce_settings").checked = p ? Boolean(p.enforce_settings) : false;
    document.getElementById("pm-autologon_enabled").checked = p ? Boolean(p.autologon_enabled) : false;
    document.getElementById("pm-autologon_user").value = p ? (p.autologon_user || "") : "";
    document.getElementById("pm-autologon_domain").value = p ? (p.autologon_domain || "") : "";
    const autoPwdEl = document.getElementById("pm-autologon_password");
    autoPwdEl.value = "";
    autoPwdEl.placeholder = p && p.has_autologon_password
        ? "•••••••• (bereits gesetzt – leer lassen zum Behalten)"
        : "Passwort des Auto-Logon-Kontos";
    toggleAutologonFields();
    document.getElementById("pm-custom_post_ps1").value = p ? (p.custom_post_ps1 || "") : "";

    state.selectedProfilePkgs = new Set(p ? p.packages : ["crmm-agent", "rustdesk-managed"]);
    toggleDomainFields();
    onProfileIsoChange();
    renderSelectedProfileChips();
    await loadProfilePicker();
    openModal("profile-modal");
}

async function saveProfileModal() {
    const profId = document.getElementById("pm-id").value;
    const uiLangEl = document.getElementById("pm-ui_language");
    const clearDomCb = document.getElementById("pm-clear_domain_password");
    const payload = {
        name: document.getElementById("pm-name").value.trim(),
        os_family: document.getElementById("pm-os_family").value,
        rmm_target_id: Number(document.getElementById("pm-rmm_target_id").value) || null,
        description: document.getElementById("pm-description").value.trim(),
        iso_id: Number(document.getElementById("pm-iso_id").value) || null,
        wim_index: Number(document.getElementById("pm-wim_index").value) || 1,
        edition_name: document.getElementById("pm-edition_name").value.trim(),
        site_key: readSiteKeyDropdown("pm-site_key_select", "pm-site_key_custom"),
        locale: document.getElementById("pm-locale").value,
        ui_language: uiLangEl ? uiLangEl.value : "",
        keyboard: document.getElementById("pm-keyboard").value,
        target_disk_id: Number(document.getElementById("pm-target_disk_id").value) || 0,
        driver_folder: document.getElementById("pm-driver_folder").value.trim(),
        local_admin_user: document.getElementById("pm-local_admin_user").value.trim(),
        local_admin_password: document.getElementById("pm-local_admin_password").value,
        join_mode: document.getElementById("pm-join_mode").value,
        domain_name: document.getElementById("pm-domain_name").value.trim(),
        domain_ou: document.getElementById("pm-domain_ou").value.trim(),
        domain_user: document.getElementById("pm-domain_user").value.trim(),
        domain_password: document.getElementById("pm-domain_password").value,
        clear_domain_password: Boolean(clearDomCb && clearDomCb.checked),
        enable_rdp: document.getElementById("pm-enable_rdp").checked ? 1 : 0,
        enable_icmp_ping: document.getElementById("pm-enable_icmp").checked ? 1 : 0,
        always_on: document.getElementById("pm-always_on").checked ? 1 : 0,
        install_windows_updates: document.getElementById("pm-win_updates").checked ? 1 : 0,
        bypass_win11_hw_checks: document.getElementById("pm-bypass_hw").checked ? 1 : 0,
        debloat_win11: document.getElementById("pm-debloat_win11").checked ? 1 : 0,
        classic_context_menu: document.getElementById("pm-classic_context_menu").checked ? 1 : 0,
        taskbar_align_left: document.getElementById("pm-taskbar_align_left").checked ? 1 : 0,
        taskbar_minimal_pins: document.getElementById("pm-taskbar_minimal_pins").checked ? 1 : 0,
        enforce_settings: document.getElementById("pm-enforce_settings").checked ? 1 : 0,
        autologon_enabled: document.getElementById("pm-autologon_enabled").checked ? 1 : 0,
        autologon_user: document.getElementById("pm-autologon_user").value.trim(),
        autologon_domain: document.getElementById("pm-autologon_domain").value.trim(),
        autologon_password: document.getElementById("pm-autologon_password").value,
        packages: Array.from(state.selectedProfilePkgs),
        custom_post_ps1: document.getElementById("pm-custom_post_ps1").value,
    };

    try {
        if (profId) {
            await api(`/api/profiles/${profId}`, { method: "PUT", body: JSON.stringify(payload) });
        } else {
            await api("/api/profiles", { method: "POST", body: JSON.stringify(payload) });
        }
        closeModal("profile-modal");
        toast("Staging-Profil gespeichert!");
        await loadProfiles();
    } catch (e) {
        toast(e.message, true);
    }
}

async function deleteProfile(id) {
    if (!confirm("Staging-Profil wirklich löschen?")) return;
    try {
        await api(`/api/profiles/${id}`, { method: "DELETE" });
        await loadProfiles();
    } catch (e) {
        toast(e.message, true);
    }
}

// =====================================================================
// Catalog & Bundles Tab
// =====================================================================
function populateCategorySelects(cats) {
    if (!cats || cats.length === 0) return;
    state.categories = cats;
    for (const selId of ["cat-filter-select", "pm-pkg-cat"]) {
        const sel = document.getElementById(selId);
        if (!sel) continue;
        const cur = sel.value;
        sel.innerHTML = `<option value="">Alle Kategorien (${cats.length})</option>` +
            cats.map(c => `<option value="${esc(c.category)}">${esc(c.category)} (${c.count})</option>`).join("");
        sel.value = cur;
    }
}

async function syncChocoCatalog() {
    toast("🔄 Synchronisiere Paket-Kataloge aller konfigurierten RMM-Ziele...");
    try {
        const res = await api("/api/catalog/sync", { method: "POST" });
        if (res.ok && Array.isArray(res.results)) {
            const parts = res.results.map(r => `${r.rmm_target_name}: ${r.ok ? r.count + " Pakete" : "Fehler"}`);
            toast(`✅ Sync abgeschlossen (${parts.join(" | ")})`);
        } else if (res.ok) {
            toast(`✅ ${res.count} Pakete erfolgreich synchronisiert!`);
        } else {
            toast(`⚠️ ${res.error}`, true);
        }
        await loadRmmTargets();
        await refreshDashboard();
        await loadCatalogView();
    } catch (e) {
        toast(e.message, true);
    }
}

async function loadBundles() {
    const data = await api("/api/bundles");
    state.bundles = data.bundles || [];
    const grid = document.getElementById("bundles-grid");
    if (!grid) return;
    grid.innerHTML = state.bundles.map(b => `<div class="profile-card">
        <div>
            <strong style="color:var(--accent);">🎁 ${esc(b.name)}</strong>
            <div class="hint" style="margin:4px 0 10px;">${esc(b.description || "")}</div>
            <div class="chip-list">${(b.packages || []).map(p => `<span class="chip">${esc(p)}</span>`).join("")}</div>
        </div>
        <div style="display:flex; justify-content:flex-end;">
            <button class="btn btn-sm btn-danger" onclick="deleteBundle(${b.id})">🗑️</button>
        </div>
    </div>`).join("");
}

function openBundleModal() {
    document.getElementById("bm-name").value = "";
    document.getElementById("bm-description").value = "";
    document.getElementById("bm-packages").value = "";
    openModal("bundle-modal");
}

async function saveBundleModal() {
    const raw = document.getElementById("bm-packages").value.trim();
    const pkgs = raw ? raw.split(/[\s,]+/).filter(Boolean) : [];
    try {
        await api("/api/bundles", {
            method: "POST",
            body: JSON.stringify({
                name: document.getElementById("bm-name").value.trim(),
                description: document.getElementById("bm-description").value.trim(),
                packages: pkgs,
            }),
        });
        closeModal("bundle-modal");
        toast("Software-Bundle gespeichert!");
        await loadBundles();
    } catch (e) {
        toast(e.message, true);
    }
}

async function deleteBundle(id) {
    await api(`/api/bundles/${id}`, { method: "DELETE" });
    await loadBundles();
}

async function loadCatalogView() {
    if (state.rmmTargets.length === 0) await loadRmmTargets();
    await loadBundles();
    const rmmEl = document.getElementById("cat-rmm-select");
    const rmmId = rmmEl ? rmmEl.value : "";
    const rmmParam = rmmId ? `&rmm_target_id=${encodeURIComponent(rmmId)}` : "";
    const q = document.getElementById("cat-search-input").value.trim();
    const cat = document.getElementById("cat-filter-select").value;
    const data = await api(`/api/catalog?q=${encodeURIComponent(q)}&category=${encodeURIComponent(cat)}&limit=300${rmmParam}`);
    populateCategorySelects(data.categories || []);
    document.getElementById("catalog-meta-sub").textContent =
        `Quelle: ${data.rmm_target_name || data.choco_base_url || "RMM"} · ${data.total_packages} Pakete · Letzter Sync: ${data.last_sync || "--"}`;

    document.getElementById("catalog-browser-grid").innerHTML = (data.items || []).map(item => `
        <div class="pkg-item" onclick="navigator.clipboard.writeText('${esc(item.id)}'); toast('Paket-ID kopiert: ${esc(item.id)}')">
            <div class="pkg-item-top">
                <span class="pkg-id">${esc(item.id)}</span>
                <span class="pkg-ver">v${esc(item.version)}${item.size_mb > 0 ? " · " + item.size_mb.toFixed(1) + " MB" : ""}</span>
            </div>
            <div class="pkg-cat">${esc(item.category)}</div>
            <div class="pkg-desc">${esc(item.description || item.name)}</div>
        </div>
    `).join("");
}

let _catTimer = null;
function debouncedLoadCatalogView() {
    clearTimeout(_catTimer);
    _catTimer = setTimeout(loadCatalogView, 200);
}

// =====================================================================
// ISOs, Secure-Boot PXE & Drivers
// =====================================================================
async function loadIsos() {
    const data = await api("/api/isos");
    state.isos = data.isos || [];
    state.activeWinpeIsoId = String(data.active_winpe_iso_id || "");
    const tbody = document.getElementById("isos-tbody");
    if (!tbody) return;

    if (state.isos.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:22px; color:var(--text-muted);">
            Keine ISOs in <code>./data/isos/</code> gefunden. Kopiere originale Windows 11 / Server 2022 ISOs in den Ordner und klicke auf <b>ISOs scannen &amp; entpacken</b>.
        </td></tr>`;
        return;
    }

    tbody.innerHTML = state.isos.map(iso => {
        const isActive = String(iso.id) === state.activeWinpeIsoId;
        const edList = (iso.editions || []).map(e => {
            const langTag = e.default_language ? ` · ${esc(e.default_language)}` : "";
            return `<span class="chip">[${e.index}] ${esc(e.name)}${langTag}</span>`;
        }).join(" ")
            || `<span class="hint">${iso.extracted ? "Extrahiert" : "Noch nicht extrahiert"}</span>`;
        return `<tr>
            <td class="mono" style="font-weight:600;">${esc(iso.filename)}</td>
            <td><span class="chip ${iso.os_family === "srv2022" ? "os-srv2022" : "os-win11"}">${iso.os_family === "srv2022" ? "Server 2022" : "Windows 11"}</span></td>
            <td>${iso.size_mb} MB</td>
            <td><div class="chip-list">${edList}</div></td>
            <td>${isActive ? `<span class="status-badge st-completed">🛡️ Aktives Secure-Boot PXE Image</span>` : `<span class="hint">Bereit als OS-Quelle via SMB3</span>`}</td>
            <td>
                <div style="display:flex; gap:6px;">
                    <button class="btn btn-sm btn-primary" onclick="activateIsoPxe(${iso.id})">🛡️ Secure-Boot PXE bauen</button>
                    <button class="btn btn-sm btn-danger" onclick="deleteIso(${iso.id})">🗑️</button>
                </div>
            </td>
        </tr>`;
    }).join("");
}

async function scanIsos() {
    toast("🔍 Scanne & entpacke ISOs in ./data/isos (kann beim ersten Mal 1-2 Min. dauern)...");
    try {
        await api("/api/isos/scan", { method: "POST" });
        toast("✅ ISO-Scan abgeschlossen!");
        await loadIsos();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function activateIsoPxe(isoId) {
    toast("🛡️ Extrahiere Microsoft bootmgfw.efi & baue Secure-Boot WinPE...");
    try {
        const res = await api(`/api/isos/${isoId}/activate-pxe`, { method: "POST" });
        toast(`✅ Secure-Boot PXE aktiv (${res.iso_filename}, boot.wim: ${res.boot_wim_mb} MB)!`);
        await loadIsos();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function uploadIsoFile(inputEl) {
    if (!inputEl.files || !inputEl.files[0]) return;
    const fd = new FormData();
    fd.append("file", inputEl.files[0]);
    toast(`⬆️ Lade ISO '${inputEl.files[0].name}' hoch & entpacke...`);
    try {
        const res = await fetch("/api/isos/upload", {
            method: "POST",
            headers: { "X-Requested-With": "WindowsStager" },
            body: fd,
        });
        if (!res.ok) {
            let msg = `ISO-Upload fehlgeschlagen (HTTP ${res.status})`;
            try { const j = await res.json(); msg = j.detail || msg; } catch {}
            throw new Error(msg);
        }
        toast("✅ ISO erfolgreich hochgeladen & registriert!");
        await loadIsos();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    } finally {
        inputEl.value = "";
    }
}

async function deleteIso(isoId) {
    if (!confirm("ISO und entpackten SMB-Ordner wirklich löschen?")) return;
    await api(`/api/isos/${isoId}`, { method: "DELETE" });
    await loadIsos();
}

async function loadDrivers() {
    const data = await api("/api/drivers");
    const drv = data.drivers || {};
    const titles = {
        winpe: "🚀 winpe (Boot-kritische Storage/NIC-Treiber: Intel VMD, VirtIO)",
        win11: "💻 win11 (Windows 11 Out-of-Box Treiber)",
        srv2022: "🖥️ srv2022 (Windows Server 2022 Treiber)",
    };
    document.getElementById("drivers-summary").innerHTML = Object.keys(titles).map(k => {
        const list = drv[k] || [];
        return `<div class="profile-card">
            <div>
                <strong style="color:var(--accent);">${titles[k]}</strong>
                <div class="hint" style="margin:6px 0;">Gefundene <code>.inf</code>-Dateien: <b>${list.length}</b></div>
                <div class="mono hint" style="max-height:110px; overflow-y:auto;">
                    ${list.length ? list.map(f => `• ${esc(f)}`).join("<br>") : "Noch keine Treiber hinterlegt."}
                </div>
            </div>
        </div>`;
    }).join("");
}

async function uploadDriverFile(inputEl) {
    if (!inputEl.files || !inputEl.files[0]) return;
    const bucket = document.getElementById("driver-bucket-select").value;
    const fd = new FormData();
    fd.append("bucket", bucket);
    fd.append("file", inputEl.files[0]);
    toast(`⬆️ Lade Treiber nach '${bucket}' hoch...`);
    try {
        const res = await fetch("/api/drivers/upload", {
            method: "POST",
            headers: { "X-Requested-With": "WindowsStager" },
            body: fd,
        });
        if (!res.ok) {
            let msg = `Treiber-Upload fehlgeschlagen (HTTP ${res.status})`;
            try { const j = await res.json(); msg = j.detail || msg; } catch {}
            throw new Error(msg);
        }
        toast("✅ Treiber erfolgreich entpackt!");
        await loadDrivers();
    } catch (e) {
        toast(e.message, true);
    } finally {
        inputEl.value = "";
    }
}

// =====================================================================
// RMM Targets & Settings
// =====================================================================
async function loadRmmTargets() {
    const data = await api("/api/rmm-targets");
    state.rmmTargets = data.rmm_targets || [];
    populateRmmTargetSelects();
    renderRmmTargetsGrid();
}

function renderRmmTargetsGrid() {
    const grid = document.getElementById("rmm-targets-grid");
    if (!grid) return;
    grid.innerHTML = state.rmmTargets.map(t => {
        const sites = t.known_site_keys_list || [];
        const sitesHtml = sites.slice(0, 8).map(raw => {
            const s = parseSiteEntry(raw);
            return `<span class="chip" title="${esc(s.key)}">📍 ${esc(s.label)}</span>`;
        }).join("")
            + (sites.length > 8 ? `<span class="chip">+${sites.length - 8} weitere</span>` : "");
        const rmmDashUrl = (t.choco_base_url || "").replace(/\/$/, "") + "/result.html";
        return `<div class="profile-card">
            <div>
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:6px;">
                    <strong style="font-size:0.98rem; color:var(--accent);">🎯 ${esc(t.name)}</strong>
                    ${t.is_default ? `<span class="chip mandatory">⭐ Standard</span>` : ""}
                </div>
                <div class="hint mono" style="margin-bottom:8px;">${esc(t.choco_base_url)} · Source: <b>${esc(t.choco_repo_id)}</b></div>
                <div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:10px;">
                    <span class="chip">📦 ${t.catalog_count || 0} Pakete</span>
                    <span class="chip">${t.has_rmm_bootstrap_token ? "🔑 Bootstrap-Token gesetzt" : "🔓 Kein Bootstrap-Token"}</span>
                </div>
                <div class="hint" style="margin-bottom:5px;">Standorte im Dropdown (${sites.length}):</div>
                <div class="chip-list">${sitesHtml || `<span class="hint">Keine Standorte hinterlegt</span>`}</div>
            </div>
            <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; border-top:1px solid var(--border); padding-top:10px; flex-wrap:wrap;">
                <a href="${esc(rmmDashUrl)}" target="_blank" rel="noopener" class="btn btn-sm">↗ RMM öffnen</a>
                <div style="display:flex; gap:6px;">
                    <button class="btn btn-sm" onclick="syncSingleRmmTarget(${t.id})">🔄 Sync</button>
                    <button class="btn btn-sm btn-primary" onclick="openRmmModal(${t.id})">✏️ Bearbeiten</button>
                    <button class="btn btn-sm btn-danger" onclick="deleteRmmTarget(${t.id})">🗑️</button>
                </div>
            </div>
        </div>`;
    }).join("");
}

function openRmmModal(targetId = null) {
    const t = targetId ? state.rmmTargets.find(x => x.id === targetId) : null;
    document.getElementById("rmm-modal-title").textContent = t ? `🎯 RMM-Ziel bearbeiten: ${t.name}` : "🎯 Neues RMM-Ziel hinzufügen";
    document.getElementById("rm-id").value = t ? t.id : "";
    document.getElementById("rm-name").value = t ? t.name : "";
    document.getElementById("rm-choco_base_url").value = t ? t.choco_base_url : "";
    document.getElementById("rm-choco_repo_id").value = t ? t.choco_repo_id : "";
    const btEl = document.getElementById("rm-rmm_bootstrap_token");
    btEl.value = "";
    btEl.placeholder = t && t.has_rmm_bootstrap_token
        ? "•••••••• (Bootstrap-Token gesetzt – leer lassen zum Behalten)"
        : "Optional: 32-stelliger Hex-HMAC-Token (bt aus ?security_status=1)";
    const clearWrap = document.getElementById("rm-clear-bt-wrap");
    const clearCb = document.getElementById("rm-clear_rmm_bootstrap_token");
    clearCb.checked = false;
    clearWrap.style.display = t && t.has_rmm_bootstrap_token ? "flex" : "none";
    document.getElementById("rm-known_site_keys").value = t && t.known_site_keys_list ? t.known_site_keys_list.join("\n") : "";
    document.getElementById("rm-is_default").checked = t ? Boolean(t.is_default) : false;
    openModal("rmm-modal");
}

async function saveRmmModal() {
    const id = document.getElementById("rm-id").value;
    const rawSites = document.getElementById("rm-known_site_keys").value;
    const siteList = rawSites.split(/[\r\n,]+/).map(s => s.trim()).filter(Boolean);
    const payload = {
        name: document.getElementById("rm-name").value.trim(),
        choco_base_url: document.getElementById("rm-choco_base_url").value.trim(),
        choco_repo_id: document.getElementById("rm-choco_repo_id").value.trim(),
        rmm_bootstrap_token: document.getElementById("rm-rmm_bootstrap_token").value.trim(),
        clear_rmm_bootstrap_token: document.getElementById("rm-clear_rmm_bootstrap_token").checked,
        known_site_keys_list: siteList,
        is_default: document.getElementById("rm-is_default").checked ? 1 : 0,
    };
    try {
        if (id) {
            await api(`/api/rmm-targets/${id}`, { method: "PUT", body: JSON.stringify(payload) });
        } else {
            await api("/api/rmm-targets", { method: "POST", body: JSON.stringify(payload) });
        }
        closeModal("rmm-modal");
        toast("✅ RMM-Ziel gespeichert!");
        await loadRmmTargets();
        await loadProfiles();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function deleteRmmTarget(id) {
    if (!confirm("Dieses RMM-Ziel wirklich löschen?")) return;
    try {
        await api(`/api/rmm-targets/${id}`, { method: "DELETE" });
        toast("RMM-Ziel entfernt.");
        await loadRmmTargets();
        await loadProfiles();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function syncSingleRmmTarget(id) {
    const t = getRmmTargetById(id);
    toast(`🔄 Synchronisiere Katalog von ${t ? t.name : "RMM"}...`);
    try {
        const res = await api(`/api/rmm-targets/${id}/sync`, { method: "POST" });
        if (res.ok) {
            toast(`✅ ${res.count} Pakete von ${res.rmm_target_name} geladen!`);
        } else {
            toast(`⚠️ ${res.error}`, true);
        }
        await loadRmmTargets();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

async function loadSettingsForm() {
    const s = await api("/api/settings");
    state.settings = s;
    for (const key of [
        "server_ip", "http_port", "network_interface", "proxydhcp_enabled",
        "unknown_mac_mode", "default_profile_id", "hostname_template", "ntp_server"
    ]) {
        const el = document.getElementById(`set-${key}`);
        if (el) el.value = s[key] ?? "";
    }
}

async function saveSettings() {
    const payload = {
        server_ip: document.getElementById("set-server_ip").value.trim(),
        network_interface: document.getElementById("set-network_interface").value.trim(),
        proxydhcp_enabled: document.getElementById("set-proxydhcp_enabled").value,
        unknown_mac_mode: document.getElementById("set-unknown_mac_mode").value,
        default_profile_id: document.getElementById("set-default_profile_id").value,
        hostname_template: document.getElementById("set-hostname_template").value.trim(),
        ntp_server: document.getElementById("set-ntp_server").value.trim(),
    };
    try {
        await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
        toast("✅ Einstellungen gespeichert & ProxyDHCP aktualisiert!");
        await loadSettingsForm();
        await refreshDashboard();
    } catch (e) {
        toast(e.message, true);
    }
}

// =====================================================================
// Initialisierung
// =====================================================================
async function initApp() {
    await loadRmmTargets();
    await loadProfiles();
    await loadSettingsForm();
    await refreshDashboard();
    await loadHosts();
    setInterval(async () => {
        await refreshDashboard();
        if (document.getElementById("tab-hosts").classList.contains("active")) {
            await loadHosts();
        }
    }, 5000);
}

window.addEventListener("DOMContentLoaded", initApp);

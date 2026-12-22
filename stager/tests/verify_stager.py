import base64
import gzip
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

# Projekt-Root in sys.path aufnehmen
ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))


def run_verification() -> None:
    tmp_data = Path(tempfile.mkdtemp(prefix="winstager_test_"))
    try:
        os.environ["RMM_BASE_URL"] = "https://rmm.example.test"
        os.environ["STAGER_DATA_DIR"] = str(tmp_data)
        os.environ["STAGER_SERVER_IP"] = "192.0.2.30"
        os.environ["STAGER_HTTP_PORT"] = "8080"
        os.environ["STAGER_ADMIN_PASSWORD"] = "SuperSecretTestPass!2026"

        from app.choco_sync import ensure_seed_catalog, search_catalog, validate_package_ids
        from app.db import (
            append_host_log_text,
            get_conn,
            get_rmm_target,
            get_settings,
            init_db,
            list_rmm_targets,
            normalize_mac,
            update_settings,
        )
        from app.pxe_builder import (
            WINPESHL_INI_CONTENT,
            allocate_unique_slug,
            build_winpe_stager_boot_cmd,
            generate_dnsmasq_config,
        )
        from app.unattend import (
            REDACTED_PLACEHOLDER,
            build_autounattend_xml,
            validate_unattend_limits,
            build_poststage_ps1,
            resolve_ui_language,
        )

        print("[1/7] Pruefe SQLite-Initialisierung, einzigartige Seed-Passwoerter & Paket-Validierung...")
        init_db()
        ensure_seed_catalog()
        settings = update_settings({"rmm_bootstrap_token": "a1b2c3d4e5f60718293a4b5c6d7e8f90"})
        assert settings["server_ip"] == "192.0.2.30"
        assert settings["http_port"] == "8080"
        assert normalize_mac("00-15-5d-0a-bc-ef") == "00:15:5D:0A:BC:EF"

        # Seeded profiles duerfen NICHT dasselbe Passwort teilen & initial_profile_passwords.txt muss existieren
        with get_conn() as conn:
            seed_pwds = [r["local_admin_password"] for r in conn.execute("SELECT local_admin_password FROM profiles").fetchall()]
        assert len(seed_pwds) >= 2 and len(set(seed_pwds)) == len(seed_pwds), "Jedes Seed-Profil braucht ein eigenes Passwort!"
        assert (tmp_data / "config" / "initial_profile_passwords.txt").exists()

        rmm_targets = list_rmm_targets()
        assert len(rmm_targets) == 1
        rmm = rmm_targets[0]
        assert rmm["choco_base_url"] == "https://rmm.example.test"

        # Leerer rmm_bootstrap_token beim Update darf bestehenden Token nicht ueberschreiben
        settings_after_empty = update_settings({"rmm_bootstrap_token": ""})
        assert settings_after_empty["rmm_bootstrap_token"] == "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        # Explizites Loeschen funktioniert
        settings_cleared = update_settings({"clear_rmm_bootstrap_token": True})
        assert settings_cleared["rmm_bootstrap_token"] == ""
        settings = update_settings({"rmm_bootstrap_token": "a1b2c3d4e5f60718293a4b5c6d7e8f90"})

        # http_port darf via update_settings nicht vom laufenden Port abweichen
        settings_port_attempt = update_settings({"http_port": "9999"})
        assert settings_port_attempt["http_port"] == "8080"

        pkgs = validate_package_ids(["firefox", "pdf24", "7zip"], enforce_kiosk=True)
        assert pkgs[0] == "crmm-agent", "crmm-agent muss immer als erstes Pflichtpaket stehen!"

        cat_res = search_catalog(query="crmm-agent")
        assert cat_res["total_packages"] >= 1
        assert any(i["id"] == "crmm-agent" for i in cat_res["items"])

        print("[2/7] Pruefe Settings-Injection-Schutz (dnsmasq & WinPE CMD)...")
        for bad_update in [
            {"network_interface": "eth0\ndhcp-script=/tmp/x.sh"},
            {"server_ip": "10.0.0.1\ndhcp-script=/tmp/x.sh"},
            {"server_ip": '10.0.0.1"&calc.exe'},
            {"network_interface": "eth0;rm -rf /"},
            {"unknown_mac_mode": "invalid_mode"},
            {"choco_base_url": "ftp://evil.local"},
        ]:
            failed = False
            try:
                update_settings(bad_update)
            except ValueError:
                failed = True
            assert failed, f"Unsichere Einstellung wurde nicht abgelehnt: {bad_update}"

        # ISO-Slug-Kollisionsschutz pruefen
        existing_map = {}
        used_slugs = set()
        s1 = allocate_unique_slug("Win 11.iso", existing_map, used_slugs)
        existing_map["Win 11.iso"] = s1
        s2 = allocate_unique_slug("win-11.iso", existing_map, used_slugs)
        existing_map["win-11.iso"] = s2
        assert s1 == "win-11" and s2 == "win-11-2", f"Slug-Kollision nicht geloest: {s1}, {s2}"

        # Log-Groessenbegrenzung pruefen
        big_log = append_host_log_text("A\n" * 50000, "LAST_LINE\n", max_chars=2048)
        assert len(big_log) <= 2048 and big_log.endswith("LAST_LINE\n")

        print("[3/7] Pruefe autounattend.xml (Echo-Chunking, RMM-URL, UILanguage, Panther-Cleanup, Redaction)...")
        with get_conn() as conn:
            win11_prof = dict(conn.execute("SELECT * FROM profiles WHERE os_family = 'win11' LIMIT 1").fetchone())
            srv_prof = dict(conn.execute("SELECT * FROM profiles WHERE os_family = 'srv2022' LIMIT 1").fetchone())

        # UI-Sprachaufloesung pruefen (ISO-Metadaten, fr-CH, en-US, expliziter Override)
        assert resolve_ui_language({"locale": "fr-CH", "ui_language": ""}) == "fr-FR"
        assert resolve_ui_language({"locale": "it-CH", "ui_language": ""}) == "it-IT"
        assert resolve_ui_language({"locale": "de-CH", "ui_language": ""}) == "de-DE"
        assert resolve_ui_language(
            {"locale": "de-CH", "ui_language": "", "wim_index": 6},
            iso={"editions_json": '[{"index": 6, "name": "Win11 Pro", "default_language": "en-US"}]'},
        ) == "en-US"
        assert resolve_ui_language(
            {"locale": "de-CH", "ui_language": "fr-FR", "wim_index": 6},
            iso={"editions_json": '[{"index": 6, "name": "Win11 Pro", "default_language": "en-US"}]'},
        ) == "fr-FR"

        # Schwieriges Passwort mit XML-Sonderzeichen (& < > " ') testen!
        win11_prof["local_admin_password"] = "P@ss&Word<2026>\"'!"
        test_host = {
            "mac": "00:15:5D:0A:BC:EF",
            "hostname": "TST-PC42",
            "site_key_override": "SITE-01",
            "extra_packages_json": '["keepassxc"]',
            "preserved_host_secret": "11223344556677889900aabbccddeeff",
            "progress_token": "deadbeefcafe1234",
        }

        xml_win11 = build_autounattend_xml(test_host, win11_prof, settings)
        root_win11 = ET.fromstring(xml_win11)
        assert root_win11.tag.endswith("unattend")
        assert "<ComputerName>TST-PC42</ComputerName>" in xml_win11
        assert "<Group>Administrators</Group>" in xml_win11
        # SetupUILanguage darf KEIN UILanguageFallback enthalten (sonst windowsPE Schema-Fehler!)
        setup_ui_nodes = root_win11.findall(".//{urn:schemas-microsoft-com:unattend}SetupUILanguage")
        assert len(setup_ui_nodes) == 1
        assert [c.tag.split("}")[-1] for c in setup_ui_nodes[0]] == ["UILanguage"]
        # Gueltiger generischer Microsoft-Installationskey vorhanden (verhindert "ProductKey kann nicht gelesen werden")
        assert "<Key>VK7JG-NPHTM-C97JM-9MPGT-3V66T</Key>" in xml_win11
        assert "<WillShowUI>OnError</WillShowUI>" in xml_win11

        # Base64-Chunks MUESSEN ein Leerzeichen vor >> haben (verhindert cmd.exe Digit-Redirect-Bug!)
        assert re.search(r"echo [A-Za-z0-9+/=]+&gt;&gt;", xml_win11) is None, "Fehlendes Leerzeichen vor >> gefunden!"
        b64_matches = re.findall(r"echo ([A-Za-z0-9+/=]+) &gt;&gt; C:\\ProgramData\\CRMM\\Staging\\stage\.b64", xml_win11)
        assert len(b64_matches) >= 1, "Base64-Staging-Chunks wurden nicht in RunSynchronous gefunden!"
        decoded_ps1_bytes = gzip.decompress(base64.b64decode("".join(b64_matches)))
        # Microsoft-Limit: RunSynchronousCommand/Path max. 259 Zeichen (sonst ist der ganze specialize-Pass ungueltig!)
        for path_node in root_win11.findall(".//{urn:schemas-microsoft-com:unattend}RunSynchronousCommand/{urn:schemas-microsoft-com:unattend}Path"):
            assert len(path_node.text) <= 259, f"Kommando zu lang ({len(path_node.text)}): {path_node.text[:80]}"
        try:
            validate_unattend_limits(xml_win11.replace("cmd.exe /c", "cmd.exe /c " + "x" * 260, 1))
        except ValueError:
            pass
        else:
            raise AssertionError("Zu langes Kommando wurde nicht abgelehnt!")
        assert decoded_ps1_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM fuer PowerShell 5.1 fehlt!"
        decoded_ps1 = decoded_ps1_bytes.decode("utf-8-sig")
        expected_ps1 = build_poststage_ps1(test_host, win11_prof, settings)
        assert decoded_ps1 == expected_ps1, "Base64-Rekonstruktion von Invoke-Stage.ps1 weicht ab!"
        assert "[{0}/{1}] Installiere Paket" in decoded_ps1
        assert "install-windows.ps1" in decoded_ps1 and "--ignore-checksums" not in decoded_ps1
        assert "X-Bootstrap-Token" in decoded_ps1
        # The registration with the token must come before the agent starts
        assert decoded_ps1.index("-Headers $regHeaders") < decoded_ps1.index("DownloadString($InstallUrl)")
        assert "11223344556677889900aabbccddeeff" in decoded_ps1
        # RMM-URL Fix pruefen (${RegisterUrl}?host=... statt $RegisterUrl?host=...)
        assert '"${RegisterUrl}?host=' in decoded_ps1
        assert '"$RegisterUrl?host=' not in decoded_ps1
        # Panther- & Staging-Cleanup in finally + Abmeldung bei Fehler pruefen
        assert "Remove-StagingSecrets -IncludeStagingDir" in decoded_ps1
        assert "C:\\Windows\\Panther" in decoded_ps1
        assert "shutdown.exe /l /f" in decoded_ps1
        # Win11 Debloat, O365-Deinstallation, Classic-Kontextmenue, Taskleiste links & Minimale Pins pruefen
        assert "OfficeClickToRun.exe" in decoded_ps1
        assert "86ca1aa0-34aa-4e8b-a509-50c905bae2a2" in decoded_ps1
        assert "TaskbarAl" in decoded_ps1

        # Auto-Logon, erzwungene Einstellungen & Teams/Outlook/OneDrive
        for needle in ('"MSTeams"', '"Microsoft.OutlookForWindows"', "OneDriveSetup.exe"):
            assert needle in decoded_ps1, needle
        assert re.search(r"\$AutoLogonEnabled\s+= 0", decoded_ps1) and re.search(r"\$EnforceSettings\s+= 0", decoded_ps1)
        al_prof = {**win11_prof, "enforce_settings": 1, "debloat_win11": 1, "autologon_enabled": 1,
                   "autologon_user": "empfang", "autologon_domain": "", "autologon_password": "Geh\u2019heim'1"}
        al_ps1 = build_poststage_ps1(test_host, al_prof, settings)
        assert base64.b64encode("Geh\u2019heim'1".encode("utf-8")).decode() in al_ps1 and "Geh\u2019heim" not in al_ps1
        assert "$AutoLogonIsAdmin   = $false" in al_ps1
        # Scharfschalten MUSS nach der Bereinigung erfolgen, sonst wird Auto-Logon sofort wieder geloescht
        assert al_ps1.rindex("Enable-PersistentAutoLogon") > al_ps1.rindex("Clear-StagingAutoLogon")
        enf = gzip.decompress(base64.b64decode(re.search(r"SettingsScriptB64\s+= '([^']+)'", al_ps1).group(1))).decode("utf-8-sig")
        assert "@@" not in enf and "'MSTeams'" in enf and "$DebloatWin11       = 1" in enf
        for needle in ("TaskbarLayoutModification.xml", 'PinListPlacement="Replace"', "Microsoft.Windows.Explorer", "StartLayoutFile",
                       "ConfigureStartPinsJSON", "CrmmClassicContextMenu", "'*WhatsApp*'", "'*LinkedIn*'", "'*AdobeExpress*'"):
            assert needle in enf, needle
        build_autounattend_xml(test_host, al_prof, settings)
        al_red = build_poststage_ps1(test_host, al_prof, settings, redact_secrets=True)
        assert base64.b64encode("Geh\u2019heim'1".encode("utf-8")).decode() not in al_red
        al_adm = build_poststage_ps1(test_host, {**al_prof, "autologon_user": ""}, settings)
        assert "$AutoLogonIsAdmin   = $true" in al_adm

        # 24/7-Betrieb: standardmaessig aus, sonst im Staging-Skript (auch Server) und im Erzwingungs-Skript
        assert re.search(r"\$AlwaysOn\s+= 0", decoded_ps1)
        ao_prof = {**win11_prof, "always_on": 1, "enforce_settings": 1, "debloat_win11": 0, "classic_context_menu": 0,
                   "taskbar_align_left": 0, "taskbar_minimal_pins": 0}
        ao_ps1 = build_poststage_ps1(test_host, ao_prof, settings)
        ao_enf = gzip.decompress(base64.b64decode(re.search(r"SettingsScriptB64\s+= '([^']+)'", ao_ps1).group(1))).decode("utf-8-sig")
        ao_srv = build_poststage_ps1(test_host, {**srv_prof, "always_on": 1}, settings)
        assert "@@" not in ao_enf
        for txt in (ao_ps1, ao_enf, ao_srv):
            assert re.search(r"\$AlwaysOn\s+= 1", txt)
            for needle in ("/hibernate off", "29f6c1db-86da-48c5-9fdb-f2b67b1f44da", "PlatformAoAcOverride", "ShowSleepOption"):
                assert needle in txt, needle
        # Muss vor der Paketinstallation greifen, sonst schlaeft der PC waehrend des Stagings ein
        assert ao_ps1.index("/hibernate off") < ao_ps1.index("DownloadString($InstallUrl)")
        build_autounattend_xml(test_host, ao_prof, settings)
        build_autounattend_xml(test_host, {**al_prof, "always_on": 1}, settings)

        # Provisioning-Skript mit Label | SiteKey Format pruefen
        site_host = {**test_host, "site_key_override": "Standort Nord | SITE-002"}
        site_ps1 = build_poststage_ps1(site_host, win11_prof, settings, rmm_target=rmm)
        assert "https://rmm.example.test" in site_ps1
        assert "'crmm'" in site_ps1
        assert "'SITE-002'" in site_ps1

        # Preview-Redaction pruefen (keine Klartext-Secrets in Preview!)
        redacted_xml = build_autounattend_xml(test_host, win11_prof, settings, redact_secrets=True)
        redacted_ps1 = build_poststage_ps1(test_host, win11_prof, settings, redact_secrets=True)
        assert "P@ss&amp;Word" not in redacted_xml
        assert REDACTED_PLACEHOLDER in redacted_xml
        assert "a1b2c3d4e5f60718293a4b5c6d7e8f90" not in redacted_ps1
        assert "11223344556677889900aabbccddeeff" not in redacted_ps1
        assert "deadbeefcafe1234" not in redacted_ps1

        print("[4/7] Pruefe autounattend.xml fuer Windows Server 2022...")
        srv_prof["local_admin_password"] = "Srv&Admin<2026>!"
        xml_srv = build_autounattend_xml({**test_host, "hostname": "TST-SRV01"}, srv_prof, settings)
        ET.fromstring(xml_srv)
        assert "<AdministratorPassword>" in xml_srv
        assert "DoNotOpenServerManagerAtLogon" in xml_srv

        print("[5/7] Pruefe WinPE stager-boot.cmd (ohne findstr/getmac, APIPA-Filter) & ProxyDHCP dnsmasq-Konfiguration...")
        boot_cmd = build_winpe_stager_boot_cmd(settings)
        assert "wpeinit.exe" in boot_cmd
        assert "\\\\192.0.2.30\\stager" in boot_cmd
        assert "/user:WORKGROUP\\stager" in boot_cmd
        assert "findstr" not in boot_cmd.lower(), "findstr fehlt in vielen Win11 boot.wim Images!"
        assert "getmac" not in boot_cmd.lower(), "getmac fehlt in vielen Win11 boot.wim Images!"
        assert "ipconfig /all" in boot_cmd
        assert "169.254." in boot_cmd
        assert 'STAGER_MODE!"=="REBOOT_LOCAL"' in boot_cmd
        assert '"/c' not in WINPESHL_INI_CONTENT and "/k X:\\Windows\\System32\\stager-boot.cmd" in WINPESHL_INI_CONTENT

        # Pruefen, dass kein echo innerhalb eines if (...)-Blocks eine unescapte ')' enthaelt (fataler CMD-Crash!)
        in_block = False
        for raw_line in boot_cmd.splitlines():
            s = raw_line.strip()
            if s.endswith("("):
                in_block = True
                continue
            if s == ")":
                in_block = False
                continue
            if in_block and s.lower().startswith("echo "):
                assert ")" not in s and "(" not in s, f"Unescapte Klammer in CMD if-Block: {s}"

        dns_cfg = generate_dnsmasq_config(settings)
        assert "dhcp-range=192.0.2.30,proxy" in dns_cfg
        assert "efi/boot/bootx64.efi" in dns_cfg
        assert "tftp-lowercase" in dns_cfg

        print("[6/7] Pruefe generiertes Invoke-Stage.ps1 (PowerShell-AST, falls verfuegbar)...")
        ps1_out = tmp_data / "generated_stage_test.ps1"
        ps1_out.write_bytes(decoded_ps1_bytes)
        if os.name == "nt" and shutil.which("powershell.exe"):
            ps_check = (
                f"$tokens = $null; $errs = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps1_out}', [ref]$tokens, [ref]$errs); "
                f"if ($errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}; "
                f"$RegisterUrl = 'https://rmm.example.test/register.aspx'; "
                f"$u = \"${{RegisterUrl}}?host=TEST01\"; "
                f"if ($u -ne 'https://rmm.example.test/register.aspx?host=TEST01') {{ exit 2 }}; "
                f"Write-Output 'PS_AST_OK'"
            )
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_check],
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 0 and "PS_AST_OK" in proc.stdout, (
                f"PowerShell AST-Pruefung fehlgeschlagen (rc={proc.returncode}):\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
            )

        print("[7/7] Pruefe FastAPI Endpunkte (Auth, CSRF, Secret-Redaction, Einmal-Token, Countdown, REBOOT_LOCAL)...")
        try:
            from fastapi.testclient import TestClient  # type: ignore
            from app.main import app as fastapi_app

            client = TestClient(fastapi_app, base_url="https://testserver")
            auth = ("admin", "SuperSecretTestPass!2026")
            csrf = {"X-Requested-With": "WindowsStager"}

            # 0) Unauthentifizierter /healthz & /pxe Endpunkt -> 200
            r_health = client.get("/healthz")
            assert r_health.status_code == 200 and r_health.json().get("status") == "ok"
            r_pxe = client.get("/pxe")
            exe = ROOT_DIR / "app/static/tools/CrmmPxeBoot.exe"  # wird erst im Container-Build erzeugt
            assert (r_pxe.status_code == 200 and r_pxe.content[:2] == b"MZ") if exe.exists() else r_pxe.status_code == 404

            # Verwaltung nur ueber HTTPS, Boot-Schnittstelle auch ueber HTTP
            plain = TestClient(fastapi_app, base_url="http://testserver", follow_redirects=False)
            assert plain.get("/", auth=auth).status_code == 307
            assert plain.post("/api/hosts", auth=auth, json={}).status_code == 403
            assert "STAGER_MODE=WAIT" in plain.get("/api/boot/checkin.cmd?mac=AA:BB:CC:DD:EE:99").text

            # 1) Ohne Passwort -> 401
            assert client.get("/api/dashboard").status_code == 401

            # 2) Leeres STAGER_ADMIN_PASSWORD -> 503 gesperrt
            os.environ["STAGER_ADMIN_PASSWORD"] = ""
            assert client.get("/api/dashboard", auth=auth).status_code == 503
            os.environ["STAGER_ADMIN_PASSWORD"] = "SuperSecretTestPass!2026"

            # 3) CSRF ohne X-Requested-With -> 403
            assert client.post("/api/hosts", auth=auth, json={"mac": "AA:BB:CC:DD:EE:01", "hostname": "PC01"}).status_code == 403

            # 4) Keine Klartext-Secrets in /api/profiles, /api/settings, /api/dashboard
            profs = client.get("/api/profiles", auth=auth).json()["profiles"]
            assert "local_admin_password" not in profs[0] and profs[0]["has_admin_password"] is True
            assert "domain_password" not in profs[0]
            sett = client.get("/api/settings", auth=auth).json()
            assert "rmm_bootstrap_token" not in sett and sett["has_rmm_bootstrap_token"] is True

            # 5) Duplizierter Profilname -> 400 (kein 500!)
            dup_resp = client.post(
                "/api/profiles",
                auth=auth,
                headers=csrf,
                json={"name": profs[0]["name"], "local_admin_password": "TestPassword123!"},
            )
            assert dup_resp.status_code == 400

            # 5b) Auto-Logon & Erzwingen: Validierung, Speicherung, keine Passwort-Ausgabe
            al = {"name": "AL-Test", "local_admin_password": "TestPassword123!", "enforce_settings": 1, "always_on": 1,
                  "autologon_enabled": 1, "autologon_user": "empfang"}
            post = lambda body: client.post("/api/profiles", auth=auth, headers=csrf, json=body)
            assert post(al).status_code == 400  # Passwort fehlt
            assert post({**al, "autologon_password": "x", "autologon_domain": "ad.local"}).status_code == 400  # kein Join
            r_al = post({**al, "autologon_password": "Kiosk!1"})
            assert r_al.status_code == 200 and "Kiosk!1" not in r_al.text
            al_p = r_al.json()["profile"]
            assert al_p["has_autologon_password"] and al_p["autologon_user"] == "empfang" and al_p["enforce_settings"] == 1 and al_p["always_on"] == 1
            put = lambda body: client.put(f"/api/profiles/{al_p['id']}", auth=auth, headers=csrf, json=body)
            assert put(al).json()["profile"]["has_autologon_password"] is True  # leer = behalten
            assert put({**al, "always_on": 0}).json()["profile"]["always_on"] == 0
            assert put({**al, "autologon_user": "anderer"}).status_code == 400  # anderes Konto -> neues Passwort
            assert put({**al, "autologon_enabled": 0}).json()["profile"]["has_autologon_password"] is False

            # 6) Checkin -> Arm -> Einmal-Token fuer unattend.xml -> Zweiter Download 403 -> REBOOT_LOCAL -> Progress-Token
            # Dummy extrahiertes ISO anlegen
            with get_conn() as conn:
                conn.execute(
                    "INSERT INTO isos (filename, slug, os_family, size_mb, extracted, has_boot_wim, editions_json, created_at) "
                    "VALUES ('Win11.iso', 'win11', 'win11', 5000, 1, 1, '[]', '01.01.2026 00:00:00')"
                )
            r_wait = client.get("/api/boot/checkin.cmd?mac=AA:BB:CC:DD:EE:11")
            assert "STAGER_MODE=WAIT" in r_wait.text
            hosts = client.get("/api/hosts", auth=auth).json()["hosts"]
            h = next(x for x in hosts if x["mac"] == "AA:BB:CC:DD:EE:11")
            assert "stage_token" not in h and "preserved_host_secret" not in h

            assert client.post(f"/api/hosts/{h['id']}/arm", auth=auth, headers=csrf, json={"armed": 1}).status_code == 200
            r_inst = client.get("/api/boot/checkin.cmd?mac=AA:BB:CC:DD:EE:11")
            assert "STAGER_MODE=INSTALL" in r_inst.text
            tok_m = re.search(r'STAGER_TOKEN=([0-9a-f]+)', r_inst.text)
            assert tok_m
            stage_tok = tok_m.group(1)

            r_xml1 = client.get(f"/api/boot/unattend.xml?mac=AA:BB:CC:DD:EE:11&token={stage_tok}")
            assert r_xml1.status_code == 200
            # Zweiter Download mit selbem Token MUSS scheitern!
            r_xml2 = client.get(f"/api/boot/unattend.xml?mac=AA:BB:CC:DD:EE:11&token={stage_tok}")
            assert r_xml2.status_code == 403

            # Naechster PXE-Boot waehrend installing_os MUSS REBOOT_LOCAL liefern!
            r_reboot = client.get("/api/boot/checkin.cmd?mac=AA:BB:CC:DD:EE:11")
            assert "STAGER_MODE=REBOOT_LOCAL" in r_reboot.text

            # stage_token darf NICHT fuer /api/boot/progress gelten
            r_prog_bad = client.post(
                "/api/boot/progress",
                json={"mac": "AA:BB:CC:DD:EE:11", "token": stage_tok, "status": "completed", "progress_pct": 100},
            )
            assert r_prog_bad.status_code == 403
            print("    FastAPI TestClient End-to-End Pruefungen OK!")
        except ImportError:
            print("    Hinweis: fastapi nicht lokal installiert – FastAPI TestClient uebersprungen (im Docker-Container aktiv).")

        print("PYTHON_VERIFICATION_OK")
    finally:
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_verification()

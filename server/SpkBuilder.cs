using System;
using System.Formats.Tar;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Crmm;

/// <summary>Builds the Synology Package Center files (.spk) from the rendered agent, so they always match this installation.</summary>
public static class SpkBuilder {
    private const UnixFileMode Executable = (UnixFileMode)0b111_101_101; // 0755
    private const UnixFileMode Plain = (UnixFileMode)0b110_100_100;      // 0644

    public static void BuildAll(string synologyDir) {
        string src = Path.Combine(synologyDir, "spk");
        string agent = File.ReadAllText(Path.Combine(synologyDir, "syno-rmm-agent.py"));
        string version = Regex.Match(agent, @"^AGENT_VERSION = ""([0-9.]+)""", RegexOptions.Multiline).Groups[1].Value;
        if (version.Length == 0) throw new InvalidDataException("AGENT_VERSION not found in the Synology agent.");

        byte[] package;
        using (var ms = new MemoryStream()) {
            using (var gz = new GZipStream(ms, CompressionLevel.Optimal, true))
            using (var tar = new TarWriter(gz, TarEntryFormat.Ustar, true)) {
                AddDirectory(tar, "bin/");
                Add(tar, "bin/syno-rmm-agent.py", Encoding.UTF8.GetBytes(agent), Executable);
                Add(tar, "bin/enable-root.sh", File.ReadAllBytes(Path.Combine(src, "enable-root.sh")), Executable);
            }
            package = ms.ToArray();
        }
        Build(synologyDir, src, package, version, true);
        Build(synologyDir, src, package, version, false);
    }

    private static void Build(string outDir, string src, byte[] package, string version, bool dsm7) {
        string brand = AppConfig.BrandName;
        byte[] icon = File.ReadAllBytes(Path.Combine(src, "icon-72.png"));
        string hint = dsm7
            ? "DSM 7. For updates of DSM and packages run once as root in the DSM task scheduler: /var/packages/crmm/target/bin/enable-root.sh"
            : "DSM 5.2 to 6.2.4.";
        string info = "package=\"crmm\"\nversion=\"" + version + "-0001\"\narch=\"noarch\"\n"
            + (dsm7 ? "os_min_ver=\"7.0-40000\"\n" : "os_min_ver=\"5.2-5565\"\nos_max_ver=\"6.9-99999\"\n")
            + "displayname=\"" + brand + " Agent\"\nmaintainer=\"" + brand + "\"\nmaintainer_url=\"" + AppConfig.BaseUrl + "\"\n"
            + "description=\"Monitoring, package and DSM patch management (" + AppConfig.BaseUrl + "). " + hint + "\"\n"
            + "startable=\"yes\"\nctl_stop=\"yes\"\nsilent_install=\"no\"\nsilent_upgrade=\"yes\"\nsilent_uninstall=\"yes\"\nthirdparty=\"yes\"\n"
            + "package_icon=\"" + Convert.ToBase64String(icon) + "\"\n";

        string target = Path.Combine(outDir, "crmm-" + (dsm7 ? "dsm7" : "dsm5-6") + ".spk");
        using (var fs = File.Create(target + ".tmp"))
        using (var tar = new TarWriter(fs, TarEntryFormat.Ustar, false)) {
            Add(tar, "INFO", Encoding.UTF8.GetBytes(info), Plain);
            Add(tar, "PACKAGE_ICON.PNG", icon, Plain);
            Add(tar, "PACKAGE_ICON_256.PNG", File.ReadAllBytes(Path.Combine(src, "icon-256.png")), Plain);
            Add(tar, "package.tgz", package, Plain);
            if (dsm7) {
                AddDirectory(tar, "conf/");
                Add(tar, "conf/privilege", Encoding.UTF8.GetBytes("{\"defaults\": {\"run-as\": \"package\"}}\n"), Plain);
                Add(tar, "conf/resource", Encoding.UTF8.GetBytes("{}\n"), Plain);
            }
            AddDirectory(tar, "WIZARD_UIFILES/");
            Add(tar, "WIZARD_UIFILES/install_uifile", File.ReadAllBytes(Path.Combine(src, "install_uifile")), Plain);
            AddDirectory(tar, "scripts/");
            byte[] noop = Encoding.UTF8.GetBytes("#!/bin/sh\nexit 0\n");
            byte[] postinst = File.ReadAllBytes(Path.Combine(src, "postinst"));
            Add(tar, "scripts/preinst", noop, Executable);
            Add(tar, "scripts/postinst", postinst, Executable);
            Add(tar, "scripts/preuninst", noop, Executable);
            Add(tar, "scripts/postuninst", File.ReadAllBytes(Path.Combine(src, "postuninst")), Executable);
            Add(tar, "scripts/preupgrade", noop, Executable);
            Add(tar, "scripts/postupgrade", postinst, Executable);
            Add(tar, "scripts/start-stop-status", File.ReadAllBytes(Path.Combine(src, "start-stop-status")), Executable);
        }
        File.Move(target + ".tmp", target, true);
    }

    private static void AddDirectory(TarWriter tar, string name) {
        tar.WriteEntry(Owned(new UstarTarEntry(TarEntryType.Directory, name), Executable));
    }

    private static void Add(TarWriter tar, string name, byte[] data, UnixFileMode mode) {
        var entry = Owned(new UstarTarEntry(TarEntryType.RegularFile, name), mode);
        entry.DataStream = new MemoryStream(data);
        tar.WriteEntry(entry);
    }

    private static UstarTarEntry Owned(UstarTarEntry entry, UnixFileMode mode) {
        entry.Mode = mode;
        entry.Uid = entry.Gid = 0;
        entry.UserName = entry.GroupName = "root";
        return entry;
    }
}

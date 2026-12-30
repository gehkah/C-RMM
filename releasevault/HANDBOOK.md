# C'RMM Vault

Version and document your own projects and bring them to target systems with one click.

## 1. The workflow

1. **Create a project**, in the browser or with `push_release.ps1 create`.
2. **Upload a draft** with version, summary and change note. Nothing changes on the target system yet.
3. **Review the diff** in the browser.
4. Click **Commit to target**. The agent applies the version immediately, the log is shown live.
5. If necessary, **restore** an earlier version.

## 2. One-time setup

Under “Users, tokens & mail”, create a token with the role **Write (editor)**. It can create projects and upload drafts, but cannot put anything live. Then in PowerShell 7:

```powershell
.\push_release.ps1 save-token -Server "https://rmm.example.com/rv"
```

The script asks for the token. It is stored encrypted with DPAPI, separately for every server.

## 3. Create and upload a project

```powershell
.\push_release.ps1 create -Dir C:\Projects\Website -Server "https://rmm.example.com/rv" -Name "Website" -Type web
.\push_release.ps1 diff   -Dir C:\Projects\Website
.\push_release.ps1 push   -Dir C:\Projects\Website -Version "v1.0.0" -Summary "First version" -NoteFile .\note.md
```

`create` writes the file `.releasevault.json` to the folder. It remembers server and project.

Anything that should not be uploaded belongs in `.releasevaultignore` (same syntax as `.gitignore`). Whatever is listed in `.gitignore` is left out as well. Files such as `.env`, `*.key` and `*.pfx` stop the upload as long as they are not excluded.

### Fetch a project and continue working on it

```powershell
.\push_release.ps1 projects -Server "https://rmm.example.com/rv"
.\push_release.ps1 pull     -Server "https://rmm.example.com/rv" -Project website -Dir C:\Projects\Website
.\push_release.ps1 versions -Dir C:\Projects\Website
.\push_release.ps1 pull     -Dir C:\Projects\Website -Version v1.0.0
```

Without `-Version` you get the latest version, even if it is still a draft. `-Version live` fetches the version that runs on the target system.

- Files that no longer exist in the fetched version are removed.
- Files you only changed locally stay. If the same file was changed in the Vault too, the Vault wins and your copy is kept below `.releasevault-backups`.
- `push` stops if a newer version was uploaded in the meantime. Run `pull` first, then upload again.

On Linux, `push_release.py` uploads projects (`create`, `diff`, `push`). There the token comes from the variable `RV_TOKEN`.

## 4. Connect a target system

1. Under “Agents & Binaries”, create an agent and run the displayed command on the target system.
2. In the project, create a target under “Target systems”: choose agent, target folder and strategy.

| Strategy | Suitable for | Behaviour |
| --- | --- | --- |
| `symlink` | Websites, apps | Every version in its own folder, `current` is switched. The web server has to point to `<target folder>/current` |
| `mirror_snapshot` | Fixed paths, scripts, configuration | Backs up the folder and then makes it identical. **Files that are not in the release are deleted**, except below “protected paths” |
| `docker_compose` | Docker stacks | Checks the compose file and restarts the stack |

With a health check the agent notices whether the new version runs. If not, it restores the previous one. For the very first rollout with `symlink` or `docker_compose` there is no previous version yet.

The agent has to be online for a commit.

On Windows, `symlink` and `docker_compose` need agent 1.1.8 or newer. `current` is missing there for a short moment while switching.

### Name of the Docker stack

With `docker_compose` every new target gets its own stack name (`rv-<folder>-<id>`), so that several projects on one host do not get in each other's way. The name is shown in the log and stored on the target system in `.releasevault-compose-name`. If you want your own name, set `name: website` in the compose file.

- Targets that were rolled out with an agent older than 1.1.8 or an older server (SSH) are called `current` and keep this name, because a stack starts with empty volumes under a new name.
- If another stack runs under the same name, the rollout stops before anything is changed. Give one of the projects its own `name:` then. Existing volumes can still be used by listing them in the compose file with `external: true` and their present name (e.g. `name: current_data`). Make a backup first.
- When the name changes, the old stack keeps running until you stop it by hand.

## 5. Roles

| Role | May |
| --- | --- |
| Viewer | view and download |
| Editor | create projects, upload drafts |
| Releaser | commit and restore |
| Admin | target systems, hooks, agents, users, tokens |

You sign in with the C'RMM login and its second factor. The account is created automatically on first access, as admin by default, because every C'RMM login can control all devices anyway. To lock someone out, **disable** the account; a deleted one would be created again.

## 6. Security

- Hooks and rollouts run with the rights of the agent, usually root or SYSTEM.
- An editor token is enough for an AI. Releaser tokens can go live without a browser. The option “interactive 2FA approval” of the target system prevents that.
- Stored Git and SSH credentials are encrypted with `RV_SECRET_KEY`. The key is in `.env` and in the backup.

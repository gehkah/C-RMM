# Security

Please report vulnerabilities privately through GitHub security advisories ("Report a vulnerability"), not in public issues.

## Model

- **The server controls every client with system rights.** Protect dashboard logins and the VM accordingly.
- People sign in through Authelia with a second factor. The application checks the session again, independent of the proxy.
- Agents authenticate with an individual secret. New agents need a bootstrap token and manual approval.
- Remote control passwords and API tokens are encrypted in the database (AES with HMAC). The key is stored on the same server and in backups.
- Only TCP 443 is published. Behind another proxy (`EDGE=npmplus` or `external`) connections from any other address are dropped, and only that proxy may state the client address.
- CrowdSec reads the access log of the edge proxy and checks requests with its virtual patching rules. It fails open: if it stops, the RMM stays reachable and only the existing bans stay active. Package downloads are not inspected.
- By default CrowdSec exchanges attacker addresses with its community. Switch off with `--no-community` or `CROWDSEC_OFFLINE=true`.
- The built-in proxy removes secret headers and long query values from its access log. NPMplus logs complete addresses, readable by root only.
- The Cloudflare token is stored by NPMplus in `data/npmplus` and therefore in backups. Limit it to the DNS of one zone.
- The client address is taken from headers only if the request comes from the bundled proxy.
- Requests from the loopback address inside the `rmm` container count as administrator only with the local token from `App_Data/rmm_local.token` (used by `rmmctl`). Never run a proxy in that container's network namespace.
- Remote control: the dashboard passes ID and password in an encrypted ticket that is valid once, for 180 seconds and only for the same login. Every person gets an own Unix user and X server; passwords do not appear in URLs, logs or process arguments. All sessions share one container.
- The package feed is readable without login; publishing is only possible from the internal Docker network. Own packages uploaded in the dashboard (login with second factor) are published by the worker; clients install them with system rights.

## WindowsStager

The optional stager belongs on a separate VM in an internal network. Its admin interface is only served over HTTPS; boot files and the one-time answer file travel unencrypted in the LAN because WinPE has no trusted certificate. See [docs/STAGER.md](docs/STAGER.md).

## Package import

Install scripts of community packages are parsed, never executed on the server. Offline packages only contain files that match a checksum from the original package; the server refuses download addresses inside private networks.

Checksums are never ignored as a whole. If the checksum of a listed package (Google Chrome, TeamViewer) is outdated, the Windows agent accepts the file only with a valid Authenticode signature of that vendor. This does not prove that the file is the version named in the package.

## Known limitations

- The Windows agent is not code-signed. Agent downloads are protected by TLS and a checksum from the same server, so a compromised server can replace agents.
- `install-windows.ps1` runs the official Chocolatey installer from community.chocolatey.org unless `chocolatey` was imported into the own feed.
- `ad-rollout.ps1 -InstallTask` stores the bootstrap token in a folder that only administrators and the task account can read. The token only allows registration; devices still need approval.
- Container base images use minor version tags, not digests.

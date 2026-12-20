# Neutral dashboard / White-label helper

For the official Linux amd64 binary installation in `/opt/rebecca`. Tested against v1.12.0. The helper is independent of panel updates and reads the installed release tag from `.binary-release.json`. It builds from that exact upstream source release, not an old bundled binary. An incompatible upstream UI change or dependency mismatch stops deployment.

## After every official update

Run as root, using the panel's own HTTPS hostname (not the node-control hostname):

```bash
curl -fsSL https://raw.githubusercontent.com/smorad3363/assistant-vps/rebecca-whitelabel/rebecca-whitelabel/apply.sh -o /tmp/rebecca-whitelabel.sh && sudo bash /tmp/rebecca-whitelabel.sh --host YOUR_PANEL_DOMAIN
```

Requires curl, Python 3, Node.js/npm, standard Linux build tools and sufficient free RAM/disk. Go and Hugo are downloaded from their official releases with checksums and cached. The script makes an isolated SQLite smoke test before it restarts the live panel, saves a version-specific backup and rolls back on failed live health checks. It does not update the upstream panel version or edit customer records.

Options: `--prepare` builds and tests without deployment; `--status` checks the current neutral dashboard; `--rollback` restores the latest helper-created backup for the same installed version. For non-default HTTPS/dashboard routes use `--port` and `--path`.

Changes: neutral panel labels, generic server icon, favicon, disabled sponsor UI, localized labels, neutral subscription fallback, and a dedicated legal/source page in place of the promotional GitHub control. Technical names, commands, upstream documentation and copyright/license notices are retained. The source of the modified build is available through the legal notices page. This is not a license bypass or a premium-feature unlock.

## Approved typography

The installer also applies the tested Vazirmatn Variable v33.003 font (served locally, with pinned SHA-256 and OFL license), 15px general/navigation text, 13px small text, 16px base text, 14px ordinary buttons, Persian RTL line spacing and text contrast tokens for light and dark themes. Traffic-rate formatting is unchanged. The installer verifies the font and stylesheet in the isolated smoke test before deployment.

Future releases are not pre-certified. A failed anchor, build, dependency or smoke check must be reviewed before adapting this script. Do not force deployment of an older binary over a newer release.

The working files and version-specific backups are stored in `/opt/rebecca-whitelabel`, outside the installation directory. The working directory can grow with successive builds; keep the latest successful source/build and needed backups.

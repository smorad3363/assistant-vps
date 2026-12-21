#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Stable, fail-closed installer/updater for the personalized binary panel.
set -Eeuo pipefail
umask 077
ROOT=/opt/rebecca-whitelabel
BASE=/opt/rebecca
DATA=/var/lib/rebecca
REPO=smorad3363/assistant-vps
BRANCH=rebecca-whitelabel
PREFIX=rebecca-whitelabel
RAW=https://raw.githubusercontent.com/$REPO
MODE=update
REQUEST=latest
DATABASE=mysql
HOST=
case "${1:-}" in
  install|--install) MODE=install; shift ;;
  update|--update) shift ;;
  check|--check) MODE=check; shift ;;
  --edition) MODE=edition; shift ;;
  --prepare) MODE=prepare; shift ;;
  --help|-h) echo 'Usage: install.sh [--install|--update|--check|--prepare|--edition] [--database mysql|mariadb|sqlite] [--version latest|vX.Y.Z] [--host domain]'; exit ;;
esac
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) REQUEST="$2"; shift 2 ;;
    --database) DATABASE="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    *) echo "Unsupported option: $1 (stable releases only)" >&2; exit 2 ;;
  esac
done
[[ "$REQUEST" = latest || "$REQUEST" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$DATABASE" =~ ^(mysql|mariadb|sqlite)$ ]]
[[ -z "$HOST" || "$HOST" =~ ^[A-Za-z0-9.-]+$ ]]
[ "$(id -u)" = 0 ] || { echo 'Run as root.' >&2; exit 1; }

# The official installer records asset_url="premium" for licensed builds.
# Never infer the edition from the version tag or the presence of a license key.
panel_edition() {
  python3 - "$BASE" "$ROOT" <<'PYEDITION'
import json, pathlib, sys, urllib.parse
base, root = map(pathlib.Path, sys.argv[1:])
meta = base / ".binary-release.json"
if not meta.exists():
    print("unknown" if (base / ".env").exists() or (base / "bin/rebecca-server").exists() else "none")
    raise SystemExit
try:
    d = json.loads(meta.read_text())
    source = d.get("asset_url", "")
    if d.get("install_mode") != "binary":
        print("unknown")
    elif source == "premium":
        print("premium")
    elif isinstance(source, str):
        u = urllib.parse.urlsplit(source)
        official = (u.scheme == "https" and u.hostname == "github.com" and u.path.startswith("/rebeccapanel/Rebecca/releases/download/"))
        local = source == "local-override" and (root / "customization-revision").is_file() and not pathlib.Path("/var/lib/rebecca/license-key").exists()
        print("free" if official or local else "unknown")
    else:
        print("unknown")
except (OSError, ValueError, TypeError):
    print("unknown")
PYEDITION
}
edition=$(panel_edition)
if [ "$MODE" = edition ]; then
  printf '%s\n' "$edition"
  exit 0
fi
if [ "$edition" = premium ]; then
  echo 'Premium installation detected. Licensed binaries, database and official launcher will remain untouched.'
  if [ "$MODE" = check ]; then
    systemctl is-active rebecca
    echo 'Premium mode: public-source white-label rebuild is not applicable; cosmetic changes are not confirmed.'
    exit 0
  fi
  echo 'Premium mode: refusing to replace licensed binaries with a public-source rebuild. Use the official Premium updater for upgrades.' >&2
  exit 3
fi
if [ "$edition" = unknown ]; then
  echo 'Unknown or unsupported installation edition; refusing any white-label changes.' >&2
  exit 3
fi

# systemd transient units may not provide HOME; Go/npm need it.
export HOME="${HOME:-/root}"
export GOPATH="${GOPATH:-$HOME/go}"
export GOCACHE="${GOCACHE:-$HOME/.cache/go-build}"
[ "$(uname -m)" = x86_64 ] || { echo 'Only Linux amd64 is supported.' >&2; exit 1; }
command -v curl >/dev/null && command -v python3 >/dev/null || { echo 'Install curl and python3 first.' >&2; exit 1; }
mkdir -p "$ROOT"/{backups,builds,tools}
chmod 700 "$ROOT" "$ROOT/backups"
exec 8>"$ROOT/update.lock"; flock -n 8 || { echo 'Another update is running.' >&2; exit 1; }
WORK=$(mktemp -d "$ROOT/builds/update.XXXXXX")
cleanup(){ rm -rf -- "$WORK"; }
trap cleanup EXIT
commit=$(curl -fsSL --retry 2 --max-time 25 -H 'Cache-Control: no-cache' "https://api.github.com/repos/$REPO/git/ref/heads/$BRANCH?ts=$(date +%s%N)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["object"]["sha"])')
[[ "$commit" =~ ^[a-f0-9]{40}$ ]]
for f in release.json apply.sh install.sh; do
  curl -fsSL --retry 2 --max-time 30 "$RAW/$commit/$PREFIX/$f" -o "$WORK/$f"
done
read -r tag revision asset digest < <(python3 - "$WORK/release.json" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1]))
assert d["schema"]==1 and re.fullmatch(r"v\d+\.\d+\.\d+",d["version"])
assert isinstance(d["revision"],int) and d["revision"]>0
assert d["asset"]=="rebecca-linux-amd64.tar.gz" and re.fullmatch(r"[a-f0-9]{64}",d["sha256"])
print(d["version"],d["revision"],d["asset"],d["sha256"])
PY
)
current=
if [ -f "$BASE/.binary-release.json" ]; then
 current=$(python3 -c 'import json;print(json.load(open("/opt/rebecca/.binary-release.json"))["tag"])')
fi
echo "Installed: ${current:-none}; personal catalog: $tag / revision $revision"
echo "Catalog commit: $commit"
[ "$MODE" != check ] || exit 0
[ "$REQUEST" = latest ] || [ "$REQUEST" = "$tag" ] || { echo 'Requested build is not in the personal stable catalog.' >&2; exit 1; }
if [ "$MODE" = install ]; then
 [ -z "$current" ] && [ ! -e "$BASE/.env" ] || { echo 'Panel already exists. Use --update.' >&2; exit 1; }
elif [ "$MODE" = update ]; then
 [ -n "$current" ] && [ -x "$BASE/bin/rebecca-server" ] && [ -f "$BASE/.env" ] || { echo 'No supported binary installation. Use --install.' >&2; exit 1; }
 python3 - "$current" "$tag" <<'PY'
import sys,re
def v(s):
 assert re.fullmatch(r"v\d+\.\d+\.\d+",s), "Only stable versions are supported"
 return tuple(map(int,s[1:].split(".")))
assert v(sys.argv[2])>=v(sys.argv[1]), "Downgrade refused"
PY
fi
# Check the official latest release against the personal catalog. Never silently
# replace the approved release with a different tag if the catalog is stale.
curl -fsSL --retry 2 --max-time 30 https://api.github.com/repos/rebeccapanel/Rebecca/releases/latest -o "$WORK/upstream.json"
python3 - "$WORK/release.json" "$WORK/upstream.json" <<'PY'
import json,sys
m,r=[json.load(open(p)) for p in sys.argv[1:]]
assert r["tag_name"]==m["version"] and not r["draft"] and not r["prerelease"], "Personal catalog is stale; update refused"
a=next(a for a in r["assets"] if a["name"]==m["asset"])
assert a.get("digest")=="sha256:"+m["sha256"], "Official release digest differs"
PY
if ! command -v node >/dev/null || ! node -e 'process.exit(+process.versions.node.split(".")[0] >= 22 ? 0 : 1)' || ! command -v npm >/dev/null; then
  nodever=v24.24.0
  nodetar=node-$nodever-linux-x64.tar.xz
  mkdir -p "$ROOT/tools/node"
  curl -fsSL --retry 2 --max-time 120 "https://nodejs.org/dist/$nodever/SHASUMS256.txt" -o "$WORK/node-sums"
  curl -fsSL --retry 2 --max-time 180 "https://nodejs.org/dist/$nodever/$nodetar" -o "$WORK/$nodetar"
  (cd "$WORK"; grep -F "  $nodetar" node-sums | sha256sum -c -; tar -xJf "$nodetar" -C "$ROOT/tools/node")
  export PATH="$ROOT/tools/node/node-$nodever-linux-x64/bin:$PATH"
fi
url="https://github.com/rebeccapanel/Rebecca/releases/download/$tag/$asset"
curl -fsSL --retry 2 --max-time 180 "$url" -o "$WORK/$asset"
printf '%s  %s\n' "$digest" "$WORK/$asset" | sha256sum -c -
mkdir "$WORK/official"
tar -xzf "$WORK/$asset" -C "$WORK/official"
test -s "$WORK/official/rebecca-server" && test -s "$WORK/official/rebecca-cli"
chmod 755 "$WORK/official/rebecca-server" "$WORK/official/rebecca-cli"
curl -fsSL --retry 2 --max-time 30 "https://raw.githubusercontent.com/rebeccapanel/Rebecca/$tag/scripts/rebecca/rebecca-binary.sh" -o "$WORK/upstream.sh"
bash -n "$WORK/upstream.sh"; bash -n "$WORK/apply.sh"; bash -n "$WORK/install.sh"
# Stage and validate customized source/binary BEFORE touching the live panel.
bash "$WORK/apply.sh" --prepare --target "$tag" --reference "$WORK/official/rebecca-server" | tee "$WORK/prepare.log"
candidate=$(sed -n 's/^Prepared: \(.*\/dist\/rebecca-server\)\. Production unchanged\.$/\1/p' "$WORK/prepare.log" | tail -1)
[[ "$candidate" == "$ROOT"/builds/*/src/dist/rebecca-server ]] && test -s "$candidate"
echo "Customized candidate validated: $candidate"
[ "$MODE" != prepare ] || exit 0
# Stable launcher delegates ordinary operations to the pinned upstream script;
# installation/update/script-update always enter through the personal repository.
install_launcher(){
 install -m 700 "$WORK/upstream.sh" "$ROOT/upstream.sh.new"; mv -f "$ROOT/upstream.sh.new" "$ROOT/upstream.sh"
 install -m 700 "$WORK/apply.sh" "$ROOT/apply.sh.new"; mv -f "$ROOT/apply.sh.new" "$ROOT/apply.sh"
 install -m 700 "$WORK/install.sh" "$ROOT/install.sh.new"; mv -f "$ROOT/install.sh.new" "$ROOT/install.sh"
 cat > "$WORK/launcher" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
url=https://raw.githubusercontent.com/smorad3363/assistant-vps/rebecca-whitelabel/rebecca-whitelabel/install.sh
case "${1:-help}" in
 install|update|check|script-update|update-script|script-install|install-script)
   action="$1"; shift
   case "$action" in script-*) action=update;; update-script|install-script) action=update;; esac
   t=$(mktemp); trap 'rm -f "$t"' EXIT
   curl -fsSL --retry 2 --max-time 30 -H 'Cache-Control: no-cache' "$url?ts=$(date +%s%N)" -o "$t"; bash -n "$t"
   bash "$t" "$action" "$@";;
 help|-h|--help)
   echo 'Personalized panel: rebecca install | update | check'
   exec bash /opt/rebecca-whitelabel/upstream.sh help;;
 migrate-binary|script-uninstall|uninstall-script)
   echo 'Use the personal installer; direct script replacement is disabled.' >&2; exit 2;;
 *) exec bash /opt/rebecca-whitelabel/upstream.sh "$@";;
esac
EOF
 install -m 755 "$WORK/launcher" /usr/local/bin/rebecca.new; mv -f /usr/local/bin/rebecca.new /usr/local/bin/rebecca
 printf '%s\n' "$commit" > "$ROOT/apply-script-commit"
 printf '%s\n' "$revision" > "$ROOT/customization-revision"
}
health(){
 local addr port proto
 addr=$(python3 - "$BASE/.env" <<'PY'
import re,sys
s=open(sys.argv[1]).read()
def get(k,default):
 m=re.search(r"(?m)^\s*"+k+r"\s*=\s*(.*?)\s*$",s)
 return m.group(1).strip("\"'") if m else default
a=get("REBECCA_GATEWAY_ADDR","")
print(a.rsplit(":",1)[-1] if a else get("UVICORN_PORT","8000"))
PY
)
 [[ "$addr" =~ ^[0-9]+$ ]] || return 1
 for n in $(seq 1 30); do
  if systemctl is-active --quiet rebecca; then
   for proto in https http; do
    if curl -kfSs --max-time 3 "$proto://127.0.0.1:$addr/dashboard/" 2>/dev/null | grep -Fq '<title>Control panel</title>'; then return 0; fi
    if [ -n "$HOST" ] && curl -kfSs --max-time 3 --resolve "$HOST:$addr:127.0.0.1" "$proto://$HOST:$addr/dashboard/" 2>/dev/null | grep -Fq '<title>Control panel</title>'; then return 0; fi
   done
  fi
  sleep 1
 done
 return 1
}
if [ "$MODE" = install ]; then
 [ "$(panel_edition)" = none ] || { echo "Installation state changed; refusing fresh installation." >&2; exit 3; }
 # Use the upstream installer for provisioning, but only the prevalidated
 # customized server is ever started. Initial admin/SSL prompts remain upstream.
 [ -t 0 ] || { echo 'Fresh installation requires an interactive terminal for admin/SSL setup.' >&2; exit 1; }
 (
  set +u
  export REBECCA_SOURCE_ONLY=1 REBECCA_BINARY_SERVER_OVERRIDE="$candidate" REBECCA_BINARY_CLI_OVERRIDE="$WORK/official/rebecca-cli" REBECCA_BINARY_OVERRIDE_VERSION="$tag"
  source "$WORK/upstream.sh"
  follow_rebecca_logs(){ :; }
  install_rebecca_script(){ :; }
  up_rebecca(){
    printf '\nREBECCA_SPONSOR_MANIFEST_URL=disabled\nREBECCA_SPONSOR_CACHE_DIR=/var/lib/rebecca/sponsor-disabled\n' >> "$BASE/.env"
    systemctl enable --now rebecca
  }
  install_command --binary --database "$DATABASE" --version "$tag"
 )
 install_launcher
 health || { echo 'Installation completed but health check failed. Inspect rebecca status.' >&2; exit 1; }
 echo 'Personalized panel installed.'
 exit 0
fi
# Live update: preserve actual database and settings. Do not copy upstream
# default configs over an existing installation. No schema downgrade.
backup="$ROOT/backups/update-$(date -u +%Y%m%d%H%M%S)"
mkdir -m 700 "$backup"
cp -a "$BASE/.env" "$BASE/.binary-release.json" "$BASE/.channel" "$backup/"
cp -a "$BASE/bin/rebecca-server" "$BASE/bin/rebecca-cli" "$backup/"
cp -a /usr/local/bin/rebecca "$backup/launcher"
for f in upstream.sh apply.sh install.sh apply-script-commit customization-revision; do
 if [ -e "$ROOT/$f" ]; then cp -a "$ROOT/$f" "$backup/$f"; fi
done
# Backup local database using URL parsed without revealing credentials.
# On an unsupported database or failed backup, exit without deployment.
python3 - "$BASE/.env" "$backup" <<'PY'
import os,re,sys,sqlite3,subprocess,urllib.parse,pathlib,shutil
env,backup=sys.argv[1:]; s=pathlib.Path(env).read_text()
m=re.search(r"(?m)^\s*SQLALCHEMY_DATABASE_URL\s*=\s*(.*?)\s*$",s)
assert m,"Database URL missing"
url=m.group(1).strip("\"'")
if url.startswith("sqlite:///"):
 p=url[len("sqlite:///"):]
 if not os.path.isabs(p): p=os.path.join("/opt/rebecca",p)
 con=sqlite3.connect("file:"+p+"?mode=ro",uri=True)
 out=sqlite3.connect(os.path.join(backup,"database.sqlite"))
 con.backup(out);out.close();con.close()
 pathlib.Path(backup,"db-kind").write_text("sqlite\n")
elif url.startswith(("mysql","mariadb")):
 u=urllib.parse.urlsplit(url)
 db=u.path.lstrip("/")
 assert db and re.fullmatch(r"[A-Za-z0-9_]+",db)
 assert u.hostname in ("localhost","127.0.0.1","::1"), "Remote MySQL needs a separately configured backup; no deployment"
 args=[shutil.which("mysqldump") or shutil.which("mariadb-dump") or "mysqldump","--single-transaction","--quick","--no-tablespaces","--routines","--events","--triggers","--protocol=socket",db]
 with open(os.path.join(backup,"database.sql"),"wb") as f: subprocess.run(args,stdout=f,check=True)
 pathlib.Path(backup,"db-kind").write_text("mysql\n")
else: raise SystemExit("Unsupported database URL; no deployment")
PY
tar -czf "$backup/data.tar.gz" -C "$DATA" --exclude='./db.sqlite3' --exclude='./db.sqlite3-wal' --exclude='./db.sqlite3-shm' .
# Same-version rollback is safe at the binary level. After a different core
# release, never automatically restore an older binary onto a migrated DB.
rollback(){
 rc=$?; trap - ERR
 if [ "$current" = "$tag" ]; then
  systemctl stop rebecca || true
  for f in rebecca-server rebecca-cli; do install -m 755 "$backup/$f" "$BASE/bin/$f.restore"; mv -f "$BASE/bin/$f.restore" "$BASE/bin/$f"; done
  cp -a "$backup/.env" "$backup/.binary-release.json" "$backup/.channel" "$BASE/"
  install -m 755 "$backup/launcher" /usr/local/bin/rebecca
  for f in upstream.sh apply.sh install.sh apply-script-commit customization-revision; do if [ -e "$backup/$f" ]; then cp -a "$backup/$f" "$ROOT/$f"; else rm -f "$ROOT/$f"; fi; done
  systemctl start rebecca || true
  echo "Deployment failed; same-version binary restored. Backup: $backup" >&2
 else
  systemctl stop rebecca || true
  echo "Upgrade failed; service stopped to avoid unsafe schema downgrade. Restore only with the matching database backup: $backup" >&2
 fi
 exit "$rc"
}
[ "$(panel_edition)" = free ] || { echo "Edition changed; deployment refused." >&2; exit 3; }
trap rollback ERR
systemctl stop rebecca
install -m 755 "$candidate" "$BASE/bin/rebecca-server.new"; mv -f "$BASE/bin/rebecca-server.new" "$BASE/bin/rebecca-server"
install -m 755 "$WORK/official/rebecca-cli" "$BASE/bin/rebecca-cli.new"; mv -f "$BASE/bin/rebecca-cli.new" "$BASE/bin/rebecca-cli"
python3 - "$BASE/.binary-release.json" "$tag" "$url" <<'PY'
import json,sys,datetime,pathlib
p=pathlib.Path(sys.argv[1]); d=json.loads(p.read_text()); d.update(tag=sys.argv[2],asset_url=sys.argv[3],installed_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
tmp=p.with_suffix(".new"); tmp.write_text(json.dumps(d,indent=2)+"\n"); tmp.replace(p)
PY
printf 'latest\n' > "$BASE/.channel"
install_launcher
systemctl start rebecca
health
trap - ERR
echo "Update complete: $tag / customization $revision; backup: $backup"

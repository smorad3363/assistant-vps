#!/usr/bin/env bash
# Verified, noninteractive install/update of GRE Manager and direct forwarding.
set -Eeuo pipefail
[[ ${EUID:-$(id -u)} == 0 ]] || { echo 'Run with sudo/root.' >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'A running systemd host is required.' >&2; exit 1; }
SOURCE_DIR=""
PANEL_PORT=""
RELEASE_REF=""
while (($#)); do
  case "$1" in
    --source-dir) [[ $# -ge 2 && -d $2 ]] || { echo 'Provide a GRE Manager source directory.' >&2; exit 1; }
      SOURCE_DIR=$(realpath "$2"); shift 2 ;;
    --release-ref) [[ $# -ge 2 && $2 =~ ^[a-f0-9]{40}$ ]] || { echo 'Supply the 40-character release manifest commit.' >&2; exit 1; }
      RELEASE_REF=$2; shift 2 ;;
    --port) [[ $# -ge 2 ]] || { echo 'Provide a panel port.' >&2; exit 1; }
      PANEL_PORT=$2; shift 2 ;;
    --update-only|--no-wizard) shift ;;
    *) echo "Unknown installation option: $1" >&2; exit 1 ;;
  esac
done
if [[ -n $SOURCE_DIR && -n $RELEASE_REF ]]; then
  echo 'Choose either a local source directory or a release manifest commit.' >&2
  exit 1
fi
if [[ -n "$PANEL_PORT" ]]; then
  if [[ ! "$PANEL_PORT" =~ ^[0-9]{4,5}$ ]] || ((10#$PANEL_PORT < 1024 || 10#$PANEL_PORT > 65535)); then
    echo 'Panel port must be between 1024 and 65535.' >&2; exit 1
  fi
fi
if command -v apt-get >/dev/null; then
  missing=0
  for binary in python3 ip iptables ping curl openssl ssh sshpass modprobe flock wg; do
    command -v "$binary" >/dev/null || missing=1
  done
  if ((missing)); then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 iproute2 iptables iputils-ping curl openssl openssh-client sshpass kmod util-linux ca-certificates tzdata wireguard-tools >/dev/null
  fi
elif command -v dnf >/dev/null; then
  dnf install -y -q python3 iproute iptables iputils curl openssl openssh-clients sshpass kmod util-linux ca-certificates tzdata wireguard-tools
else
  echo 'Supported installers: Debian/Ubuntu apt, or dnf-based Linux.' >&2; exit 1
fi
install -d -m 700 /etc/gremgr /var/lib/gremgr /etc/gremgr/backups /etc/gremgr/tls
exec 9>/run/lock/gremgr-install.lock
flock -x 9
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
BASE='https://raw.githubusercontent.com/smorad3363/assistant-vps'
if [[ -n "$SOURCE_DIR" ]]; then
  cp "$SOURCE_DIR/release.json" "$work/release.json"
else
  curl -fsSL --retry 2 --connect-timeout 10 --max-time 90 "$BASE/${RELEASE_REF:-master}/gre-manager/release.json" -o "$work/release.json"
fi
python3 - "$work/release.json" > "$work/files" <<'PY'
import json,re,sys
m=json.load(open(sys.argv[1]))
if m.get('schema')!=1 or not re.fullmatch(r'[0-9a-f]{40}|WORKTREE',m.get('revision','')):
 raise SystemExit('Invalid release revision.')
files=m.get('files',{})
required={'install.sh','gremgr.sh','pair.py','legacy-restore.sh','gremgr-worker.service','gremgr-web.service','panel/worker.py','panel/web.py','panel/engine.py','panel/controller.py','panel/static/index.html','panel/static/app.js','panel/static/style.css','gremgr-nord-pilot.service','prepare-xray-bundle.sh','install-web-release.sh','panel/nord_web.py','panel/nord_pilot.py'}
if not required.issubset(files) or len(files)>100: raise SystemExit('Incomplete package manifest.')
for path,digest in files.items():
 if not re.fullmatch(r'[a-zA-Z0-9_./@-]+',path) or path.startswith('/') or '..' in path.split('/') or not re.fullmatch(r'[0-9a-f]{64}',digest):
  raise SystemExit('Invalid manifest path or digest.')
 print(path+' '+digest)
PY
REVISION=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["revision"])' "$work/release.json")
VERSION=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$work/release.json")
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid version.' >&2; exit 1; }
[[ -n "$SOURCE_DIR" || "$REVISION" != WORKTREE ]] || { echo 'A development manifest cannot be downloaded.' >&2; exit 1; }
while read -r file digest; do
  mkdir -p "$work/package/$(dirname "$file")"
  if [[ -n "$SOURCE_DIR" ]]; then
    cp "$SOURCE_DIR/$file" "$work/package/$file"
  else
    curl -fsSL --retry 2 --connect-timeout 10 --max-time 90 "$BASE/$REVISION/gre-manager/$file" -o "$work/package/$file"
  fi
  printf '%s  %s\n' "$digest" "$work/package/$file" | sha256sum -c --status
done < "$work/files"
bash "$work/package/prepare-xray-bundle.sh" "$work/package"
python3 -m compileall -q "$work/package/panel"
for script in install.sh gremgr.sh legacy-restore.sh; do bash -n "$work/package/$script"; done
getent group gremgr >/dev/null || groupadd --system gremgr
id gremgr >/dev/null 2>&1 || useradd --system --gid gremgr --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin gremgr
install -d -m 755 /opt/gremgr/releases
release=$(mktemp -d "/opt/gremgr/releases/$VERSION-$REVISION-XXXXXX")
cp -a "$work/package/." "$release/"
find "$release" -type d -exec chmod 755 {} +
find "$release" -type f -exec chmod 644 {} +
chmod 755 "$release/gremgr.sh" "$release/legacy-restore.sh" "$release/install.sh" "$release/pair.py" "$release/prepare-xray-bundle.sh" "$release/install-web-release.sh"
cp "$work/release.json" "$release/release.json"
backup="/etc/gremgr/backups/install-$(date +%Y%m%d-%H%M%S)-$$"
install -d -m 700 "$backup"
old_release=""
if [[ -e /opt/gremgr/current ]]; then old_release=$(readlink -f /opt/gremgr/current); fi
targets=(/usr/local/sbin/gremgr /usr/local/sbin/gremgr-pair /etc/systemd/system/gremgr-worker.service
         /etc/systemd/system/gremgr-web.service /etc/systemd/system/gremgr-nord-pilot.service /etc/systemd/system/gremgr-web.service.d/90-nord-pilot.conf /etc/systemd/system/gremgr-certificate.service
         /etc/systemd/system/gremgr-certificate.timer /etc/gremgr/panel.json /etc/gremgr/tls/cert.pem /etc/gremgr/tls/key.pem)
services=(gremgr-worker.service gremgr-nord-pilot.service gremgr-web.service)
restart=()
enabled=()
for unit in "${services[@]}"; do
  if systemctl is-active --quiet "$unit" 2>/dev/null; then restart+=("$unit"); fi
  if systemctl is-enabled --quiet "$unit" 2>/dev/null; then enabled+=("$unit"); fi
done
activated=false
install_owner=$BASHPID
owned_password=false
owned_rules_absent=false
peer_monitor=false
state_db=/var/lib/gremgr/panel.sqlite3
if systemctl is-active --quiet gremgr-peer-monitor.service 2>/dev/null; then peer_monitor=true; fi
if iptables-save > "$work/kernel-before" 2>/dev/null &&
   ! grep -Eq '^:GMP_(PRE|POST|LOCAL|FWD|INPUT|COUNT|MSS|MSS_LOCAL)[[:space:]]' "$work/kernel-before"; then
  owned_rules_absent=true
fi

trim_install_backups() {
  if ! (cd "$release" && python3 -c 'import sys; from panel.store import prune_install_backups; prune_install_backups(sys.argv[1])' "$backup"); then
    echo 'Old installation backups could not be pruned.' >&2
  fi
}

rollback_install() {
  local code=$1 target saved
  if [[ $BASHPID != "$install_owner" ]]; then exit "$code"; fi
  trap - ERR HUP INT TERM
  set +e
  echo "The panel update failed. Installation backup: $backup" >&2
  if $activated; then
    if [[ ${GITHUB_ACTIONS:-} == true ]]; then
      systemctl show "${services[@]}" -p Id -p ActiveState -p SubState -p Result -p ExecMainStatus >&2
      journalctl -u gremgr-worker.service -u gremgr-web.service -n 24 --no-pager >&2
    fi
    systemctl stop "${services[@]}"
    systemctl disable "${services[@]}" >/dev/null 2>&1
    if [[ -n "$old_release" && -d "$old_release" ]]; then
      ln -sfn "$old_release" /opt/gremgr/current.rollback
      mv -Tf /opt/gremgr/current.rollback /opt/gremgr/current
    elif [[ $(readlink -f /opt/gremgr/current) == "$release" ]]; then
      rm -f /opt/gremgr/current
    fi
    for target in "${targets[@]}"; do
      saved="$backup/$(basename "$target")"
      if [[ -e "$saved" || -L "$saved" ]]; then
        cp -a --remove-destination "$saved" "$target"
      else
        rm -f -- "$target"
      fi
    done
    if $owned_password && [[ -f "$state_db" ]]; then
      python3 - "$state_db" <<'PY'
from contextlib import closing
import sqlite3, sys
with closing(sqlite3.connect(sys.argv[1], timeout=15)) as db, db:
    db.execute("DELETE FROM secrets WHERE key='password'")
PY
    fi
    if $owned_rules_absent; then
      (cd "$release" && env -u GRE_PANEL_HOME python3 -c 'from panel.engine import Engine; from panel.store import Paths; Engine(Paths()).clear_owned()')
    fi
    systemctl daemon-reload
    if ((${#enabled[@]})); then systemctl enable "${enabled[@]}" >/dev/null; fi
    systemctl reset-failed "${services[@]}" 2>/dev/null
  fi
  if ((${#restart[@]})); then systemctl start "${restart[@]}"; fi
  if $activated && $peer_monitor; then systemctl start gremgr-peer-monitor.service; fi
  if $activated; then trim_install_backups; fi
  exit "$code"
}

trap 'rollback_install $?' ERR
trap 'rollback_install 129' HUP
trap 'rollback_install 130' INT
trap 'rollback_install 143' TERM
if [[ -n "$old_release" ]] && (("${#restart[@]}")); then systemctl stop "${restart[@]}"; fi
for target in "${targets[@]}"; do
  [[ ! -e "$target" && ! -L "$target" ]] || cp -a "$target" "$backup/$(basename "$target")"
done
if [[ -n "$old_release" ]]; then printf '%s\n' "$old_release" > "$backup/previous-release"; fi
activated=true
ln -sfn "$release" /opt/gremgr/current.new
mv -Tf /opt/gremgr/current.new /opt/gremgr/current
install -m 755 "$release/gremgr.sh" /usr/local/sbin/gremgr
install -m 755 "$release/pair.py" /usr/local/sbin/gremgr-pair
install -m 644 "$release/gremgr-worker.service" /etc/systemd/system/gremgr-worker.service
install -m 644 "$release/gremgr-web.service" /etc/systemd/system/gremgr-web.service
install -m 644 "$release/gremgr-nord-pilot.service" /etc/systemd/system/gremgr-nord-pilot.service
rm -f /etc/systemd/system/gremgr-web.service.d/90-nord-pilot.conf
install -m 644 "$release/gremgr-certificate.service" /etc/systemd/system/gremgr-certificate.service
install -m 644 "$release/gremgr-certificate.timer" /etc/systemd/system/gremgr-certificate.timer
previous_password=$(python3 - "$state_db" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3, sys
path = Path(sys.argv[1])
previous = False
if path.is_file():
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=15)) as db:
        table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='secrets'").fetchone()
        previous = table is not None and db.execute("SELECT 1 FROM secrets WHERE key='password'").fetchone() is not None
print('yes' if previous else 'no')
PY
)
if [[ $previous_password == no ]]; then owned_password=true; fi
init_args=()
if [[ -n "$PANEL_PORT" ]]; then
  init_args+=(--port "$PANEL_PORT")
fi
(cd "$release" && env -u GRE_PANEL_HOME python3 -m panel.cli init "${init_args[@]}") > "$work/initialize"
if [[ ! -s /etc/gremgr/tls/cert.pem || ! -s /etc/gremgr/tls/key.pem ]]; then
  openssl req -x509 -newkey ed25519 -nodes -keyout /etc/gremgr/tls/key.pem -out /etc/gremgr/tls/cert.pem -days 365 -subj '/CN=GRE Manager' >/dev/null 2>&1
  chmod 600 /etc/gremgr/tls/key.pem /etc/gremgr/tls/cert.pem
fi
install -d -m 750 -o root -g gremgr /run/gremgr
systemctl daemon-reload
systemctl enable "${services[@]}" >/dev/null
systemctl start "${services[@]}"
readiness_url=$(python3 - <<'PY'
import json
from pathlib import Path
settings = json.loads(Path('/etc/gremgr/panel.json').read_text())['settings']
host = {'0.0.0.0': '127.0.0.1', '::': '::1'}.get(settings['bind'], settings['bind'])
if ':' in host:
    host = '[' + host + ']'
protocol = 'https' if settings['tls'] else 'http'
print(f"{protocol}://{host}:{settings['port']}/")
PY
)
ready=0
for attempt in {1..30}; do
  if systemctl is-active --quiet gremgr-worker.service && systemctl is-active --quiet gremgr-nord-pilot.service && systemctl is-active --quiet gremgr-web.service &&
     curl --noproxy '*' -kfsS --connect-timeout 1 --max-time 2 "$readiness_url" -o "$work/readiness" 2>/dev/null &&
     grep -Fq 'GRE Manager' "$work/readiness"; then ready=1; break; fi
  sleep 1
done
if (( ! ready )); then rollback_install 1; fi
trap - ERR HUP INT TERM
trim_install_backups
cat "$work/initialize"
if [[ ${GRE_PANEL_SKIP_ACME:-0} != 1 ]]; then
  if (cd "$release" && python3 -m panel.certificates configure); then
    if [[ ! -x /opt/gremgr/acme-venv/bin/certbot ]]; then
      if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
      fi
      python3 -m venv /opt/gremgr/acme-venv
      /opt/gremgr/acme-venv/bin/pip install --disable-pip-version-check --quiet --timeout 30 'certbot==5.10.0'
    fi
    systemctl enable --now gremgr-certificate.timer >/dev/null
    if ! systemctl start gremgr-certificate.service; then
      echo 'Automatic IP certificate issuance is pending. See its status in Settings; renewal will retry.' >&2
    fi
  else
    echo 'Automatic certificates require a public assigned IPv4. The panel remains available with its initial certificate.' >&2
  fi
fi
echo "GRE Manager $VERSION installed. All management is in the web panel."
python3 - <<'PY'
import json,subprocess
c=json.load(open('/etc/gremgr/panel.json'))['settings']
if c.get('hostname'): ips=[c['hostname']]
else:
 try: ips=[subprocess.check_output(['ip','-j','-4','route','get','1.1.1.1'],text=True)];ips=[json.loads(ips[0])[0].get('prefsrc','SERVER_IP')]
 except Exception: ips=['SERVER_IP']
for ip in ips: print('Panel: https://'+ip+':'+str(c['port']))
from pathlib import Path
try: t=json.loads(Path('/etc/gremgr/tls/automation.json').read_text())
except (OSError, ValueError): t={}
print('HTTPS: '+str(t.get('status','manual'))+'. Automatic certificate status is shown in Settings.')
PY
# Keep application rollbacks bounded; never removes configuration or history.
python3 - <<'PY'
import pathlib,shutil
base=pathlib.Path('/opt/gremgr/releases');current=pathlib.Path('/opt/gremgr/current').resolve()
others=sorted((p for p in base.iterdir() if p.is_dir() and p!=current),key=lambda p:p.stat().st_mtime,reverse=True)
for p in others[2:]: shutil.rmtree(p)
PY

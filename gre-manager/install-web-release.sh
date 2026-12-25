#!/usr/bin/env bash
# Update a verified web-only GRE Manager release without restarting the traffic worker.
set -Eeuo pipefail
umask 077
[[ $EUID = 0 && $# = 1 && $1 =~ ^[a-f0-9]{40}$ ]] || { echo 'Usage: install-web-release.sh <manifest-commit-sha>' >&2; exit 2; }
ref=$1
base=https://raw.githubusercontent.com/smorad3363/assistant-vps
old=$(readlink -f /opt/gremgr/current)
[[ -f "$old/release.json" ]]
systemctl is-active --quiet gremgr-worker.service
systemctl is-active --quiet gremgr-web.service
[[ ! -e /run/netns/gmnord-test ]] || { echo 'A Nord test is running; update cancelled.' >&2; exit 1; }
exec 9>/run/lock/gremgr-install.lock
flock -x 9
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 2 --connect-timeout 10 --max-time 60 "$base/$ref/gre-manager/release.json" -o "$work/release.json"
python3 - "$old" "$work/release.json" > "$work/files" <<'PY'
import hashlib,json,re,sys
from pathlib import Path
old=Path(sys.argv[1]); previous=json.loads((old/'release.json').read_text()); manifest=json.loads(Path(sys.argv[2]).read_text())
assert manifest.get('schema')==1 and re.fullmatch(r'[a-f0-9]{40}',manifest.get('revision',''))
assert manifest['version']==previous['version']
assert set(previous['files']) <= set(manifest['files']) and len(manifest['files'])<=100
allowed={'install.sh','gremgr-web.service','gremgr-nord-pilot.service','prepare-xray-bundle.sh','install-web-release.sh','panel/static/index.html','panel/static/app.js','panel/static/style.css'}
for name,digest in manifest['files'].items():
    assert re.fullmatch(r'[a-zA-Z0-9_./@-]+',name) and not name.startswith('/') and '..' not in name.split('/')
    assert re.fullmatch(r'[a-f0-9]{64}',digest)
    if previous['files'].get(name)!=digest:
        assert name in allowed or re.fullmatch(r'panel/nord_[a-z_]+\.py',name), 'Not a web-only update: '+name
    if name in previous['files']:
        assert hashlib.sha256((old/name).read_bytes()).hexdigest()==previous['files'][name], 'Installed base mismatch: '+name
    print(name,digest)
PY
revision=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["revision"])' "$work/release.json")
version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$work/release.json")
mkdir -p "$work/package"
while read -r file digest; do
  mkdir -p "$work/package/$(dirname "$file")"
  if [[ -f "$old/$file" ]] && printf '%s  %s\n' "$digest" "$old/$file" | sha256sum -c --status; then
    cp "$old/$file" "$work/package/$file"
  else
    curl -fsSL --retry 2 --connect-timeout 10 --max-time 60 "$base/$revision/gre-manager/$file" -o "$work/package/$file"
  fi
  printf '%s  %s\n' "$digest" "$work/package/$file" | sha256sum -c --status
done < "$work/files"
bash "$work/package/prepare-xray-bundle.sh" "$work/package"
cp "$work/release.json" "$work/package/release.json"
python3 -m compileall -q "$work/package/panel"
if command -v node >/dev/null; then node --check "$work/package/panel/static/app.js"; fi
release=$(mktemp -d "/opt/gremgr/releases/$version-$revision-XXXXXX")
cp -a "$work/package/." "$release/"
find "$release" -type d -exec chmod 755 {} +
find "$release" -type f -exec chmod 644 {} +
chmod 755 "$release/"*.sh "$release/pair.py"
backup=$(mktemp -d "/etc/gremgr/backups/web-release-$(date +%Y%m%d-%H%M%S)-XXXXXX")
printf '%s\n' "$old" > "$backup/previous-release"
worker=$(systemctl show gremgr-worker.service -p MainPID --value)
units=(/etc/systemd/system/gremgr-web.service /etc/systemd/system/gremgr-nord-pilot.service /etc/systemd/system/gremgr-web.service.d/90-nord-pilot.conf)
old_nord_active=false; old_nord_enabled=false
if systemctl is-active --quiet gremgr-nord-pilot.service; then old_nord_active=true; fi
if systemctl is-enabled --quiet gremgr-nord-pilot.service 2>/dev/null; then old_nord_enabled=true; fi
for f in "${units[@]}"; do if [[ -f "$f" ]]; then cp -a "$f" "$backup/$(basename "$f")"; fi; done
rollback(){
  code=$?; trap - ERR INT TERM; set +e
  systemctl stop gremgr-web.service gremgr-nord-pilot.service
  systemctl disable gremgr-nord-pilot.service >/dev/null 2>&1
  ln -sfn "$old" /opt/gremgr/current.rollback
  mv -Tf /opt/gremgr/current.rollback /opt/gremgr/current
  for f in "${units[@]}"; do
    if [[ -f "$backup/$(basename "$f")" ]]; then cp -a "$backup/$(basename "$f")" "$f"; else rm -f "$f"; fi
  done
  systemctl daemon-reload
  if $old_nord_enabled; then systemctl enable gremgr-nord-pilot.service; fi
  if $old_nord_active; then systemctl start gremgr-nord-pilot.service; fi
  systemctl start gremgr-web.service
  echo "WEB_RELEASE_ROLLBACK backup=$backup"
  exit "${code:-1}"
}
ip -4 route show default > "$work/default.before"
nft -s list ruleset > "$work/nft.before"
ss -H -lnt | awk '{print $4}' | sort > "$work/listen.before"
trap rollback ERR INT TERM
ln -sfn "$release" /opt/gremgr/current.new
mv -Tf /opt/gremgr/current.new /opt/gremgr/current
install -m 644 "$release/gremgr-web.service" "${units[0]}"
install -m 644 "$release/gremgr-nord-pilot.service" "${units[1]}"
rm -f "${units[2]}"
systemctl daemon-reload
systemctl enable gremgr-nord-pilot.service >/dev/null
systemctl restart gremgr-nord-pilot.service gremgr-web.service
url=$(python3 - <<'PY'
import json
s=json.load(open('/etc/gremgr/panel.json'))['settings']
host={'0.0.0.0':'127.0.0.1','::':'::1'}.get(s['bind'],s['bind'])
if ':' in host:host='['+host+']'
print(('https' if s['tls'] else 'http')+'://'+host+':'+str(s['port']))
PY
)
ready=0
for i in {1..15}; do
  if systemctl is-active --quiet gremgr-nord-pilot.service && test -S /run/gremgr-nord/control.sock && curl --noproxy '*' -kfsS --connect-timeout 1 --max-time 2 "$url/" -o "$work/live.html" 2>/dev/null && cmp -s "$work/live.html" "$release/panel/static/index.html"; then ready=1; break; fi
  sleep 1
done
((ready))
curl --noproxy '*' -kfsS --max-time 5 "$url/app.js" | cmp - "$release/panel/static/app.js"
curl --noproxy '*' -kfsS --max-time 5 "$url/style.css" | cmp - "$release/panel/static/style.css"
test "$worker" = "$(systemctl show gremgr-worker.service -p MainPID --value)"
cmp "$work/default.before" <(ip -4 route show default)
cmp "$work/nft.before" <(nft -s list ruleset)
cmp "$work/listen.before" <(ss -H -lnt | awk '{print $4}' | sort)
systemctl is-active gremgr-worker.service gremgr-web.service gremgr-nord-pilot.service
trap - ERR INT TERM
echo "WEB_RELEASE_PASS revision=$revision manifest=$ref worker=$worker backup=$backup"

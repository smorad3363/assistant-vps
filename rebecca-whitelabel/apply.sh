#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Rebuild the installed release with neutral UI identity; never downgrade the core.
set -Eeuo pipefail
umask 077
BASE=/opt/rebecca
ROOT=/opt/rebecca-whitelabel
BIN=$BASE/bin/rebecca-server
MODE=apply
TARGET=
REFERENCE=
HOST=localhost
PORT=443
DASH=/dashboard/
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prepare) MODE=prepare; shift ;;
    --target) TARGET="$2"; shift 2 ;;
    --reference) REFERENCE="$2"; shift 2 ;;
    --status) MODE=status; shift ;;
    --rollback) MODE=rollback; shift ;;
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --path) DASH="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "Run with sudo/root." >&2; exit 1; }
for x in python3 curl tar sha256sum flock systemctl; do command -v "$x" >/dev/null || { echo "Missing tool: $x" >&2; exit 1; }; done
if [ -n "$TARGET" ] || [ -n "$REFERENCE" ]; then
  [ "$MODE" = prepare ] && [[ "$TARGET" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -f "$REFERENCE" ] || { echo "Target preparation requires --prepare --target vX.Y.Z --reference OFFICIAL_SERVER" >&2; exit 1; }
else
  [ -f "$BASE/.binary-release.json" ] && [ -x "$BIN" ] && [ -f "$BASE/.env" ] || { echo "Supported installation: official Linux binary at /opt/rebecca." >&2; exit 1; }
fi
[[ "$HOST" =~ ^[A-Za-z0-9.-]+$ && "$PORT" =~ ^[0-9]+$ && "$DASH" == /* ]] || exit 2
mkdir -p "$ROOT"/{tools,builds,backups}
chmod 700 "$ROOT" "$ROOT/backups"
exec 9>"$ROOT/lock"
flock -n 9 || { echo "Another white-label operation is running." >&2; exit 1; }
if [ -n "$TARGET" ]; then tag="$TARGET"; else tag=$(python3 -c 'import json;print(json.load(open("/opt/rebecca/.binary-release.json"))["tag"])'); fi
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unsupported release tag: $tag. No changes made." >&2; exit 1; }
arch=$(uname -m)
[ "$arch" = x86_64 ] || { echo "This script currently supports Linux amd64 only." >&2; exit 1; }
health() {
  local expected="$1"
  local i
  for i in $(seq 1 20); do
    if systemctl is-active --quiet rebecca &&
       curl -kfSs --max-time 3 --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT$DASH" 2>/dev/null | grep -Fq "$expected"; then
      return 0
    fi
    sleep 1
  done
  return 1
}
echo "Installed release: $tag"
if [ "$MODE" = status ]; then
  systemctl is-active rebecca
  if health '<title>Control panel</title>'; then echo "Neutral dashboard active."; else echo "Neutral dashboard not confirmed."; fi
  exit
fi
if [ "$MODE" = rollback ]; then
  backup=$(find "$ROOT/backups" -maxdepth 1 -type d -name "$tag-*" | sort | tail -1)
  [ -n "$backup" ] && [ -s "$backup/server" ] && [ -f "$backup/env" ] || { echo "No backup for installed release $tag." >&2; exit 1; }
  [ "$(cat "$backup/tag")" = "$tag" ] || exit 1
  # Restore only the binary and the sponsor-related settings, not unrelated settings changed since.
  install -m 755 "$backup/server" "$BIN.restore"
  mv -f "$BIN.restore" "$BIN"
  python3 - "$BASE/.env" "$backup/env" <<'PY'
import re,sys
from pathlib import Path
p,b=map(Path,sys.argv[1:])
pat=re.compile(r'^\s*REBECCA_SPONSOR_(?:MANIFEST_URL|CACHE_DIR)\s*=')
keep=[l for l in p.read_text().splitlines() if not pat.match(l)]
keep += [l for l in b.read_text().splitlines() if pat.match(l)]
p.write_text('\n'.join(keep)+'\n')
PY
  systemctl restart rebecca
  systemctl is-active rebecca
  echo "Restored $backup (same release)."
  exit
fi
command -v node >/dev/null && command -v npm >/dev/null || { echo "Node.js and npm are required." >&2; exit 1; }
reference="$BIN"
if [ -n "$REFERENCE" ]; then reference=$(realpath "$REFERENCE"); fi
initial=$(sha256sum "$reference" | awk '{print $1}')
stage=$(mktemp -d "$ROOT/builds/$tag.XXXXXX")
echo "Build directory: $stage"
curl -fLSs --retry 2 --max-time 120 "https://codeload.github.com/rebeccapanel/Rebecca/tar.gz/refs/tags/$tag" -o "$stage/upstream.tar.gz"
mkdir "$stage/src"
tar -xzf "$stage/upstream.tar.gz" --strip-components=1 -C "$stage/src"
cd "$stage/src"
gover=$(awk '$1=="go"{print $2;exit}' go.mod)
[[ "$gover" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unknown Go toolchain; stop for review." >&2; exit 1; }
hugover=$(python3 -c 'import re;from pathlib import Path;s=Path(".github/workflows/binary-build.yml").read_text();m=re.search(r"hugo-version:\s*[\x27\x22]?([0-9.]+)",s);print(m.group(1) if m else "")')
[[ "$hugover" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unknown Hugo version; stop for review." >&2; exit 1; }
GOTOOL="$ROOT/tools/go$gover/go/bin/go"
if [ ! -x "$GOTOOL" ]; then
  t=$(mktemp -d "$ROOT/tools/go-download.XXXXXX")
  name="go$gover.linux-amd64.tar.gz"
  curl -fLSs --retry 2 --max-time 60 'https://go.dev/dl/?mode=json&include=all' -o "$t/releases.json"
  python3 - "$t/releases.json" "$name" <<'PY' > "$t/checksum"
import json,sys
j=json.load(open(sys.argv[1]))
n=sys.argv[2]
print(next(x['sha256']+'  '+n for r in j for x in r['files'] if x['filename']==n))
PY
  curl -fLSs --retry 2 --max-time 180 "https://go.dev/dl/$name" -o "$t/$name"
  (cd "$t"; sha256sum -c checksum; tar -xzf "$name")
  mkdir -p "$ROOT/tools/go$gover"
  mv "$t/go" "$ROOT/tools/go$gover/go"
  rm -rf "$t"
fi
HUGO_BIN="$ROOT/tools/hugo-$hugover/hugo"
if [ ! -x "$HUGO_BIN" ]; then
  t=$(mktemp -d "$ROOT/tools/hugo-download.XXXXXX")
  name="hugo_extended_$hugover"_linux-amd64.tar.gz
  url="https://github.com/gohugoio/hugo/releases/download/v$hugover"
  curl -fLSs --retry 2 --max-time 120 "$url/$name" -o "$t/$name"
  curl -fLSs --retry 2 --max-time 60 "$url/hugo_$hugover"_checksums.txt -o "$t/checksums"
  (cd "$t"; grep -F " $name" checksums | sha256sum -c -; tar -xzf "$name" hugo)
  mkdir -p "$ROOT/tools/hugo-$hugover"
  mv "$t/hugo" "$HUGO_BIN"
  rm -rf "$t"
fi
export PATH="$(dirname "$GOTOOL"):$PATH" HUGO_BIN
export GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB NODE_OPTIONS=--max-old-space-size=1536
# Each required source anchor must still exist. Fail closed if upstream changes the UI architecture.
python3 - "$tag" <<'PY'
import json,re,struct,sys,zlib
from pathlib import Path
tag=sys.argv[1]
def patch(name,pairs):
    p=Path(name); s=p.read_text()
    for a,b in pairs:
        if a not in s: raise SystemExit("Upstream changed: "+name+"; anchor missing: "+a[:80])
        s=s.replace(a,b)
    p.write_text(s)
svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/></svg>'
p=Path('dashboard/src/assets/logo.svg')
assert p.is_file()
p.write_text(svg+'\n')
patch('dashboard/index.html',[('<title>Rebecca</title>','<title>Control panel</title>'),('content="Rebecca"','content="Control panel"')])
patch('dashboard/src/pages/Login.tsx',[('\n\t\t\t\t\t\t\t\tRebecca\n','\n\t\t\t\t\t\t\t\t{t("menu")}\n')])
patch('dashboard/src/components/BootScreen.tsx',[('import { useColorMode }','import { useTranslation } from "react-i18next";\nimport { useColorMode }'),('const { colorMode } = useColorMode();','const { colorMode } = useColorMode();\n\tconst { t } = useTranslation();'),('\n\t\t\t\t\tRebecca\n','\n\t\t\t\t\t{t("menu")}\n')])
patch('dashboard/src/components/AppSidebar.tsx',[('const [activeIndex, setActiveIndex] = useState(0);','const { t } = useTranslation();\n\t\tconst [activeIndex, setActiveIndex] = useState(0);'),('alt: "Rebecca"','alt: t("menu")'),('label: "Rebecca"','label: t("menu")'),('alt="Rebecca"','alt={t("menu")}'),('}, [sponsors]);','}, [sponsors, t]);')])
patch('dashboard/src/components/SponsorCarousel.tsx',[('item.isSponsor ? item.label : "Rebecca"','item.isSponsor ? item.label : t("menu")')])
patch('dashboard/src/components/NodeFormModal.tsx',[('placeholder="Rebecca-S2"','placeholder="Node-2"')])
patch('dashboard/src/components/InboundsManager/FormDrawer.tsx',[('same Rebecca user','same panel user'),('to Rebecca quota','to the panel quota')])
patch('dashboard/src/components/AppLayout.tsx',[('const canSeeSponsors =\n\t\teffectiveRole === AdminRole.FullAccess || effectiveRole === AdminRole.Sudo;','const canSeeSponsors = false;')])
p=Path('dashboard/src/components/GitHubStars.tsx')
assert 'GITHUB_REPO_URL' in p.read_text()
p.write_text('''import { type FC } from "react";
import { useTranslation } from "react-i18next";
import { FileText } from "lucide-react";
export interface GitHubStarsProps { compact?: boolean; className?: string; }
export const GitHubStars: FC<GitHubStarsProps> = ({ compact = false }) => {
 const { t } = useTranslation();
 return <a href="/statics/legal-notices.html" target="_blank" rel="noopener noreferrer" data-header-github-stars="true" aria-label={t("legal.notices")} title={t("legal.notices")} className="inline-flex h-[34px] shrink-0 items-center justify-center gap-2 rounded-[10px] border border-panel-border px-2.5 text-panel-text-muted hover:text-panel-text">
 <FileText size={16} aria-hidden="true" />{!compact && <span className="text-xs">{t("legal.notices")}</span>}
 </a>;
};
export default GitHubStars;
''')
for p in Path('dashboard/public/statics/locales').glob('*.json'):
    lang=p.stem
    generic={'en':'the panel','fa':'پنل','ru':'панель','zh':'面板'}.get(lang,'panel')
    label={'en':'Control panel','fa':'پنل مدیریت','ru':'Панель управления','zh':'管理面板'}.get(lang,'Control panel')
    legal={'en':'Legal notices','fa':'مجوزها','ru':'Лицензии','zh':'许可声明'}.get(lang,'Legal notices')
    def walk(v):
        if isinstance(v,str):
            # Preserve commands, URL paths, locale keys and internal identifiers.
            v=re.sub(r'(?<![\w/.-])Rebecca[- ](?:Node|node)(?![\w/.-])',{'fa':'نود','ru':'узел','zh':'节点'}.get(lang,'node'),v)
            v=re.sub(r'(?<![\w/.-])Rebecca(?![\w/.-])',generic,v)
            v=v.replace('Rebecca',generic).replace('ربیکا','پنل').replace('ربکا','پنل')
            return v.replace('پنل پنل','پنل').replace('the panel panel','the panel')
        if isinstance(v,dict): return {k:walk(x) for k,x in v.items()}
        if isinstance(v,list): return [walk(x) for x in v]
        return v
    d=walk(json.loads(p.read_text()))
    d['menu']=label;d['legal.notices']=legal
    p.write_text(json.dumps(d,ensure_ascii=False,indent='\t')+'\n')
def png(n):
    rows=[]
    for y in range(n):
        row=bytearray()
        for x in range(n):
            X,Y=(x+.5)*24/n,(y+.5)*24/n
            on=False
            for top in (4,13):
                if 3<=X<=21 and top<=Y<=top+7:
                    on |= min(X-3,21-X,Y-top,top+7-Y)<=1.4
                on |= (6.2<=X<=7.8 and top+2.7<=Y<=top+4.3) or (11<=X<=17 and abs(Y-top-3.5)<.7)
            row.extend((100,116,139,255) if on else (0,0,0,0))
        rows.append(b'\x00'+row)
    def chunk(t,data): return struct.pack('>I',len(data))+t+data+struct.pack('>I',zlib.crc32(t+data)&0xffffffff)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',n,n,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(b''.join(rows)))+chunk(b'IEND',b'')
icons=Path('dashboard/public/statics/favicon')
assert icons.is_dir()
for p in icons.glob('*.png'):
    n=struct.unpack('>I',p.read_bytes()[16:20])[0]
    assert 8<=n<=1024
    p.write_bytes(png(n))
data=png(32);(icons/'favicon.ico').write_bytes(struct.pack('<HHHBBBBHHII',0,1,1,32,32,0,0,1,32,len(data),22)+data)
(icons/'safari-pinned-tab.svg').write_text(svg+'\n')
p=Path('templates/subscription/index.html')
s=p.read_text()
assert '>Rebecca<' in s and 'id="brand-logo"' in s
s=s.replace('>Rebecca<','>Subscription<').replace('content="Rebecca"','content="Subscription"').replace('"name":"Rebecca"','"name":"Subscription"')
s,n=re.subn(r'(<div id="brand-logo"[^>]*>\s*)<svg\b.*?</svg>',lambda m:m.group(1)+svg.replace('viewBox=', 'class="h-6 w-6 text-base-content" aria-hidden="true" viewBox='),s,count=1,flags=re.S)
assert n==1
p.write_text(s)
for p in [Path('internal/app/api/docs.go'),Path('internal/app/api/openapi/openapi.json')]:
    p.write_text(p.read_text().replace('Rebecca API','Management API'))
# Keep required license, attribution and matching source in a dedicated legal page.
p=Path('dashboard/public/statics/legal-notices.html')
p.write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>Legal notices</title><meta name="viewport" content="width=device-width, initial-scale=1"><main style="max-width:680px;margin:3rem auto;padding:1rem;font:16px/1.6 system-ui"><h1>Legal notices</h1><p>Modified software release '+tag+'. Copyright and attribution are preserved in the linked license.</p><p>GNU Affero General Public License, version 3. No warranty. Recipients may convey under that license.</p><p><a href="/statics/AGPL-3.0.txt">License</a> · <a href="/statics/corresponding-source.tar.gz">Corresponding source</a></p></main></html>')
Path('dashboard/public/statics/AGPL-3.0.txt').write_bytes(Path('LICENSE').read_bytes())
print('Source patch OK; runtime identifiers and protocol definitions unchanged.')
PY
# Approved typography and contrast pass (Vazirmatn v33.003, local OFL font).
# Pin the exact font used in the tested UI; verify both archive and extracted files.
fontcache="$ROOT/tools/vazirmatn-v33.003.zip"
fontsha=0a9afd41967e6f57096a56a181a23f81a2b999b62f1f2a4e4b26736580854fdb
if ! printf '%s  %s\n' "$fontsha" "$fontcache" | sha256sum -c --status; then
  curl -fLSs --retry 2 --max-time 120 'https://github.com/rastikerdar/vazirmatn/releases/download/v33.003/vazirmatn-v33.003.zip' -o "$fontcache.new"
  printf '%s  %s\n' "$fontsha" "$fontcache.new" | sha256sum -c -
  mv -f "$fontcache.new" "$fontcache"
fi
python3 - "$fontcache" <<'PY'
from pathlib import Path
import zipfile,re,hashlib,sys
def require(condition,message):
    if not condition: raise SystemExit(message)
with zipfile.ZipFile(sys.argv[1]) as z:
    font=z.read('fonts/webfonts/Vazirmatn[wght].woff2')
    license=z.read('OFL.txt')
    require(hashlib.sha256(font).hexdigest()=='4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92','Font checksum mismatch')
    require(hashlib.sha256(license).hexdigest()=='17e355067c8284f47743a1ee3b1ef7ff684ff0601eda357f9353b10b3016ab31','Font license checksum mismatch')
    dest=Path('dashboard/public/statics/fonts')
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'Vazirmatn-VF.woff2').write_bytes(font)
    (dest/'Vazirmatn-OFL.txt').write_bytes(license)
p=Path('dashboard/src/index.scss')
s=p.read_text()
pairs=[
 ('--rb-font-stack: "Arad", "Inter", system-ui,','--rb-font-stack: "Vazirmatn", "Arad", system-ui,'),
 ('--rb-panel-text-secondary: #b8b8b8;','--rb-panel-text-secondary: #d0d0d0;'),
 ('--rb-panel-text-muted: #8a8a8a;','--rb-panel-text-muted: #a3a3a3;'),
 ('--rb-panel-text-muted: #626d7a;','--rb-panel-text-muted: #586270;'),
]
for a,b in pairs:
    require(a in s,'Upstream typography anchor missing: '+a)
    s=s.replace(a,b)
s += r'''

/* Readability pass: shared text roles, local variable font, compact UI. */
@font-face {
  font-family: "Vazirmatn";
  src: url("/statics/fonts/Vazirmatn-VF.woff2") format("woff2");
  font-style: normal;
  font-weight: 100 900;
  font-display: swap;
}

body {
  font-size: 15px;
  font-weight: 500;
  line-height: 1.6;
  font-synthesis: none;
}

:where(button, input, select, textarea) {
  font-family: inherit;
}

/* Explicit roles; keep code, small numeric badges and chart labels compact. */
:where(.text-xs, [class~="text-[12px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-sm, [class~="text-[13px]"], [class~="text-[0.8125rem]"]):not(.font-mono) {
  font-size: 15px;
}
:where([class~="text-[11px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-panel-text-muted, .text-muted-foreground):is([class~="text-[9px]"], [class~="text-[10px]"], [class~="text-[11px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-base):not(.font-mono) {
  font-size: 16px;
}
:where(.font-thin, .font-extralight, .font-light, .font-normal):not(.font-mono) {
  font-weight: 500;
}
:where(h1, h2, h3, h4, [role="heading"]):is(.font-bold, .font-extrabold, .font-black) {
  font-weight: 600;
}
:where(.text-gray-400, .text-gray-500, .text-slate-400, .text-slate-500) {
  color: var(--rb-panel-text-muted);
}
:where(.rb-theme-dark, .chakra-ui-dark) :where([class~="dark:text-gray-400"], [class~="dark:text-gray-500"], [class~="dark:text-slate-400"], [class~="dark:text-slate-500"]) {
  color: var(--rb-panel-text-muted);
}

/* Persian/Arabic tracking and line spacing, without modifying alignment. */
html[dir="rtl"] :where(.tracking-tight, .tracking-tighter, .tracking-wide, .tracking-wider, .tracking-widest, [class*="tracking-["]):not(.font-mono) {
  letter-spacing: 0;
}
html[dir="rtl"] :where(.text-xs, .text-sm, [class~="text-[11px]"], [class~="text-[12px]"], [class~="text-[13px]"]):not(.leading-none, .font-mono, .truncate) {
  line-height: 1.6;
}
html[dir="rtl"] :where(h1, h2, h3, h4, [role="heading"]) {
  line-height: 1.4;
  letter-spacing: 0;
}


/* Second readability pass: retain button dimensions and compact counters. */
:where(button, [role="button"], [data-slot="button"]):is(.text-sm, [class~="text-[13px]"], [class~="text-[14px]"]) {
  font-size: 14px;
}
:where(button, [role="button"], [data-slot="button"]):is(.text-xs, [class~="text-[11px]"], [class~="text-[12px]"]) {
  font-size: 13px;
}
/* Sidebar links and section labels, without expanding row heights. */
:where(aside, nav, [data-slot="sidebar"]) :is(a, button, [role="button"])[class~="text-[13px]"] {
  font-size: 15px;
}
'''
p.write_text(s)
p=Path('dashboard/src/components/AppSidebar.tsx')
s=p.read_text()
require('text-[13px]' in s,'Upstream sidebar typography changed')
s=s.replace('text-[13px]','text-[15px]').replace('text-[11px] font-bold tracking-wider','text-[13px] font-semibold tracking-wider')
p.write_text(s)
p=Path('dashboard/index.html')
s=p.read_text()
s,n=re.subn(r'\s*<link\s+rel="stylesheet"\s+href="https://fonts.googleapis.com/css2\?family=Inter:[^"]*"[^>]*?/?>','',s,count=1,flags=re.S)
require(n==1,'Upstream Inter stylesheet anchor missing')
p.write_text(s)
print('Approved typography: 15px body/navigation, 13px small text, 16px base, 14px buttons; contrast tokens applied.')
PY
# Preserve the approved username behavior and Persian subscription status defaults.
python3 - <<'PY'
from pathlib import Path
patches = {
  "dashboard/src/components/UserDialog.tsx": [
    [
      "const [randomUsernameLoading, setRandomUsernameLoading] = useState(false);",
      "const [randomUsernameLoading, setRandomUsernameLoading] = useState(false);\n\tconst generatedUsernameRef = useRef(false);"
    ],
    [
      "if (defaults.generate_username && untouched(\"username\")) {",
      "if (defaults.generate_username && untouched(\"username\") && !form.getFieldState(\"username\").isDirty) {"
    ],
    [
      "form.setValue(\"username\", result, { shouldDirty: false });",
      "generatedUsernameRef.current = true;\n\t\t\tform.setValue(\"username\", result, { shouldDirty: false, shouldValidate: true });\n\t\t\tconst input = document.getElementById(\"user-username\") as HTMLInputElement | null;\n\t\t\tif (input && document.activeElement === input) input.select();"
    ],
    [
      "form.setValue(\"username\", result, { shouldDirty: true, shouldValidate: true });",
      "generatedUsernameRef.current = !isEditing;\n\t\tform.setValue(\"username\", result, { shouldDirty: true, shouldValidate: true });"
    ],
    [
      "{...form.register(\"username\")}",
      "{...form.register(\"username\")}\n\t\t\t\t\t\tonFocus={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonClick={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonKeyDown={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current && !event.ctrlKey && !event.metaKey && !event.altKey && (event.key.length === 1 || event.key === \"Backspace\" || event.key === \"Delete\")) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonBeforeInput={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonPaste={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonChange={(event) => {\n\t\t\t\t\t\t\tgeneratedUsernameRef.current = false;\n\t\t\t\t\t\t\tvoid form.register(\"username\").onChange(event);\n\t\t\t\t\t\t}}"
    ]
  ],
  "dashboard/src/service/defaults.ts": [
    [
      "generate_username: false,",
      "generate_username: true,"
    ]
  ],
  "internal/app/defaults/defaults.go": [
    [
      "return Defaults{}, nil",
      "return Defaults{Users: Users{GenerateUsername: true}}, nil"
    ],
    [
      "var d Defaults",
      "d := Defaults{Users: Users{GenerateUsername: true}}"
    ]
  ],
  "internal/app/settings/placeholders.go": [
    [
      "\"Subscription expired\"",
      "\"اشتراک منقضی شده\""
    ],
    [
      "\"Traffic limit reached\"",
      "\"حجم اشتراک تمام شده\""
    ],
    [
      "\"Subscription disabled\"",
      "\"اشتراک غیرفعال است\""
    ]
  ],
  "internal/app/user/subscription.go": [
    [
      "\"Subscription expired\"",
      "\"اشتراک منقضی شده\""
    ],
    [
      "\"Traffic limit reached\"",
      "\"حجم اشتراک تمام شده\""
    ],
    [
      "\"Subscription disabled\"",
      "\"اشتراک غیرفعال است\""
    ]
  ]
}
for name, pairs in patches.items():
    p=Path(name); s=p.read_text()
    for a,b in pairs:
        expected = 3 if a == 'return Defaults{}, nil' else 1
        if s.count(a) != expected: raise SystemExit('Upstream changed: '+name+'; anchor: '+a[:80])
        s=s.replace(a,b)
    p.write_text(s)
print('Random username and Persian subscription status defaults applied.')
PY
# Personal stable update catalog and detached host updater.
python3 - <<'PY'
from pathlib import Path
patches = {
  "internal/app/api/maintenance.go": [
    [
      "repo := \"rebeccapanel/Rebecca\"",
      "repo := systemapp.PanelUpdateRepo"
    ]
  ],
  "internal/app/system/maintenance.go": [
    [
      "PanelUpdateRepo = \"rebeccapanel/Rebecca\"",
      "PanelUpdateRepo = \"smorad3363/assistant-vps\""
    ],
    [
      "func (c *GitHubUpdateChecker) Builds(ctx context.Context, repo string) (BuildCatalog, error) {",
      "type personalRelease struct {\n\tVersion string `json:\"version\"`\n\tRevision int `json:\"revision\"`\n\tPublished string `json:\"published_at\"`\n\tSchema int `json:\"schema\"`\n}\n\nconst personalReleaseURL = \"https://raw.githubusercontent.com/smorad3363/assistant-vps/rebecca-whitelabel/rebecca-whitelabel/release.json\"\nconst personalReleasePage = \"https://github.com/smorad3363/assistant-vps/tree/rebecca-whitelabel/rebecca-whitelabel\"\n\nfunc (c *GitHubUpdateChecker) personalRelease(ctx context.Context) (personalRelease, error) {\n\tvar r personalRelease\n\tif err := c.getJSON(ctx, personalReleaseURL, &r); err != nil { return r, err }\n\tif r.Schema != 1 || r.Revision < 1 || !regexp.MustCompile(`^v[0-9]+\\.[0-9]+\\.[0-9]+#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Rebuild the installed release with neutral UI identity; never downgrade the core.
set -Eeuo pipefail
umask 077
BASE=/opt/rebecca
ROOT=/opt/rebecca-whitelabel
BIN=$BASE/bin/rebecca-server
MODE=apply
TARGET=
REFERENCE=
HOST=localhost
PORT=443
DASH=/dashboard/
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prepare) MODE=prepare; shift ;;
    --target) TARGET="$2"; shift 2 ;;
    --reference) REFERENCE="$2"; shift 2 ;;
    --status) MODE=status; shift ;;
    --rollback) MODE=rollback; shift ;;
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --path) DASH="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "Run with sudo/root." >&2; exit 1; }
for x in python3 curl tar sha256sum flock systemctl; do command -v "$x" >/dev/null || { echo "Missing tool: $x" >&2; exit 1; }; done
if [ -n "$TARGET" ] || [ -n "$REFERENCE" ]; then
  [ "$MODE" = prepare ] && [[ "$TARGET" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -f "$REFERENCE" ] || { echo "Target preparation requires --prepare --target vX.Y.Z --reference OFFICIAL_SERVER" >&2; exit 1; }
else
  [ -f "$BASE/.binary-release.json" ] && [ -x "$BIN" ] && [ -f "$BASE/.env" ] || { echo "Supported installation: official Linux binary at /opt/rebecca." >&2; exit 1; }
fi
[[ "$HOST" =~ ^[A-Za-z0-9.-]+$ && "$PORT" =~ ^[0-9]+$ && "$DASH" == /* ]] || exit 2
mkdir -p "$ROOT"/{tools,builds,backups}
chmod 700 "$ROOT" "$ROOT/backups"
exec 9>"$ROOT/lock"
flock -n 9 || { echo "Another white-label operation is running." >&2; exit 1; }
if [ -n "$TARGET" ]; then tag="$TARGET"; else tag=$(python3 -c 'import json;print(json.load(open("/opt/rebecca/.binary-release.json"))["tag"])'); fi
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unsupported release tag: $tag. No changes made." >&2; exit 1; }
arch=$(uname -m)
[ "$arch" = x86_64 ] || { echo "This script currently supports Linux amd64 only." >&2; exit 1; }
health() {
  local expected="$1"
  local i
  for i in $(seq 1 20); do
    if systemctl is-active --quiet rebecca &&
       curl -kfSs --max-time 3 --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT$DASH" 2>/dev/null | grep -Fq "$expected"; then
      return 0
    fi
    sleep 1
  done
  return 1
}
echo "Installed release: $tag"
if [ "$MODE" = status ]; then
  systemctl is-active rebecca
  if health '<title>Control panel</title>'; then echo "Neutral dashboard active."; else echo "Neutral dashboard not confirmed."; fi
  exit
fi
if [ "$MODE" = rollback ]; then
  backup=$(find "$ROOT/backups" -maxdepth 1 -type d -name "$tag-*" | sort | tail -1)
  [ -n "$backup" ] && [ -s "$backup/server" ] && [ -f "$backup/env" ] || { echo "No backup for installed release $tag." >&2; exit 1; }
  [ "$(cat "$backup/tag")" = "$tag" ] || exit 1
  # Restore only the binary and the sponsor-related settings, not unrelated settings changed since.
  install -m 755 "$backup/server" "$BIN.restore"
  mv -f "$BIN.restore" "$BIN"
  python3 - "$BASE/.env" "$backup/env" <<'PY'
import re,sys
from pathlib import Path
p,b=map(Path,sys.argv[1:])
pat=re.compile(r'^\s*REBECCA_SPONSOR_(?:MANIFEST_URL|CACHE_DIR)\s*=')
keep=[l for l in p.read_text().splitlines() if not pat.match(l)]
keep += [l for l in b.read_text().splitlines() if pat.match(l)]
p.write_text('\n'.join(keep)+'\n')
PY
  systemctl restart rebecca
  systemctl is-active rebecca
  echo "Restored $backup (same release)."
  exit
fi
command -v node >/dev/null && command -v npm >/dev/null || { echo "Node.js and npm are required." >&2; exit 1; }
reference="$BIN"
if [ -n "$REFERENCE" ]; then reference=$(realpath "$REFERENCE"); fi
initial=$(sha256sum "$reference" | awk '{print $1}')
stage=$(mktemp -d "$ROOT/builds/$tag.XXXXXX")
echo "Build directory: $stage"
curl -fLSs --retry 2 --max-time 120 "https://codeload.github.com/rebeccapanel/Rebecca/tar.gz/refs/tags/$tag" -o "$stage/upstream.tar.gz"
mkdir "$stage/src"
tar -xzf "$stage/upstream.tar.gz" --strip-components=1 -C "$stage/src"
cd "$stage/src"
gover=$(awk '$1=="go"{print $2;exit}' go.mod)
[[ "$gover" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unknown Go toolchain; stop for review." >&2; exit 1; }
hugover=$(python3 -c 'import re;from pathlib import Path;s=Path(".github/workflows/binary-build.yml").read_text();m=re.search(r"hugo-version:\s*[\x27\x22]?([0-9.]+)",s);print(m.group(1) if m else "")')
[[ "$hugover" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unknown Hugo version; stop for review." >&2; exit 1; }
GOTOOL="$ROOT/tools/go$gover/go/bin/go"
if [ ! -x "$GOTOOL" ]; then
  t=$(mktemp -d "$ROOT/tools/go-download.XXXXXX")
  name="go$gover.linux-amd64.tar.gz"
  curl -fLSs --retry 2 --max-time 60 'https://go.dev/dl/?mode=json&include=all' -o "$t/releases.json"
  python3 - "$t/releases.json" "$name" <<'PY' > "$t/checksum"
import json,sys
j=json.load(open(sys.argv[1]))
n=sys.argv[2]
print(next(x['sha256']+'  '+n for r in j for x in r['files'] if x['filename']==n))
PY
  curl -fLSs --retry 2 --max-time 180 "https://go.dev/dl/$name" -o "$t/$name"
  (cd "$t"; sha256sum -c checksum; tar -xzf "$name")
  mkdir -p "$ROOT/tools/go$gover"
  mv "$t/go" "$ROOT/tools/go$gover/go"
  rm -rf "$t"
fi
HUGO_BIN="$ROOT/tools/hugo-$hugover/hugo"
if [ ! -x "$HUGO_BIN" ]; then
  t=$(mktemp -d "$ROOT/tools/hugo-download.XXXXXX")
  name="hugo_extended_$hugover"_linux-amd64.tar.gz
  url="https://github.com/gohugoio/hugo/releases/download/v$hugover"
  curl -fLSs --retry 2 --max-time 120 "$url/$name" -o "$t/$name"
  curl -fLSs --retry 2 --max-time 60 "$url/hugo_$hugover"_checksums.txt -o "$t/checksums"
  (cd "$t"; grep -F " $name" checksums | sha256sum -c -; tar -xzf "$name" hugo)
  mkdir -p "$ROOT/tools/hugo-$hugover"
  mv "$t/hugo" "$HUGO_BIN"
  rm -rf "$t"
fi
export PATH="$(dirname "$GOTOOL"):$PATH" HUGO_BIN
export GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB NODE_OPTIONS=--max-old-space-size=1536
# Each required source anchor must still exist. Fail closed if upstream changes the UI architecture.
python3 - "$tag" <<'PY'
import json,re,struct,sys,zlib
from pathlib import Path
tag=sys.argv[1]
def patch(name,pairs):
    p=Path(name); s=p.read_text()
    for a,b in pairs:
        if a not in s: raise SystemExit("Upstream changed: "+name+"; anchor missing: "+a[:80])
        s=s.replace(a,b)
    p.write_text(s)
svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/></svg>'
p=Path('dashboard/src/assets/logo.svg')
assert p.is_file()
p.write_text(svg+'\n')
patch('dashboard/index.html',[('<title>Rebecca</title>','<title>Control panel</title>'),('content="Rebecca"','content="Control panel"')])
patch('dashboard/src/pages/Login.tsx',[('\n\t\t\t\t\t\t\t\tRebecca\n','\n\t\t\t\t\t\t\t\t{t("menu")}\n')])
patch('dashboard/src/components/BootScreen.tsx',[('import { useColorMode }','import { useTranslation } from "react-i18next";\nimport { useColorMode }'),('const { colorMode } = useColorMode();','const { colorMode } = useColorMode();\n\tconst { t } = useTranslation();'),('\n\t\t\t\t\tRebecca\n','\n\t\t\t\t\t{t("menu")}\n')])
patch('dashboard/src/components/AppSidebar.tsx',[('const [activeIndex, setActiveIndex] = useState(0);','const { t } = useTranslation();\n\t\tconst [activeIndex, setActiveIndex] = useState(0);'),('alt: "Rebecca"','alt: t("menu")'),('label: "Rebecca"','label: t("menu")'),('alt="Rebecca"','alt={t("menu")}'),('}, [sponsors]);','}, [sponsors, t]);')])
patch('dashboard/src/components/SponsorCarousel.tsx',[('item.isSponsor ? item.label : "Rebecca"','item.isSponsor ? item.label : t("menu")')])
patch('dashboard/src/components/NodeFormModal.tsx',[('placeholder="Rebecca-S2"','placeholder="Node-2"')])
patch('dashboard/src/components/InboundsManager/FormDrawer.tsx',[('same Rebecca user','same panel user'),('to Rebecca quota','to the panel quota')])
patch('dashboard/src/components/AppLayout.tsx',[('const canSeeSponsors =\n\t\teffectiveRole === AdminRole.FullAccess || effectiveRole === AdminRole.Sudo;','const canSeeSponsors = false;')])
p=Path('dashboard/src/components/GitHubStars.tsx')
assert 'GITHUB_REPO_URL' in p.read_text()
p.write_text('''import { type FC } from "react";
import { useTranslation } from "react-i18next";
import { FileText } from "lucide-react";
export interface GitHubStarsProps { compact?: boolean; className?: string; }
export const GitHubStars: FC<GitHubStarsProps> = ({ compact = false }) => {
 const { t } = useTranslation();
 return <a href="/statics/legal-notices.html" target="_blank" rel="noopener noreferrer" data-header-github-stars="true" aria-label={t("legal.notices")} title={t("legal.notices")} className="inline-flex h-[34px] shrink-0 items-center justify-center gap-2 rounded-[10px] border border-panel-border px-2.5 text-panel-text-muted hover:text-panel-text">
 <FileText size={16} aria-hidden="true" />{!compact && <span className="text-xs">{t("legal.notices")}</span>}
 </a>;
};
export default GitHubStars;
''')
for p in Path('dashboard/public/statics/locales').glob('*.json'):
    lang=p.stem
    generic={'en':'the panel','fa':'پنل','ru':'панель','zh':'面板'}.get(lang,'panel')
    label={'en':'Control panel','fa':'پنل مدیریت','ru':'Панель управления','zh':'管理面板'}.get(lang,'Control panel')
    legal={'en':'Legal notices','fa':'مجوزها','ru':'Лицензии','zh':'许可声明'}.get(lang,'Legal notices')
    def walk(v):
        if isinstance(v,str):
            # Preserve commands, URL paths, locale keys and internal identifiers.
            v=re.sub(r'(?<![\w/.-])Rebecca[- ](?:Node|node)(?![\w/.-])',{'fa':'نود','ru':'узел','zh':'节点'}.get(lang,'node'),v)
            v=re.sub(r'(?<![\w/.-])Rebecca(?![\w/.-])',generic,v)
            v=v.replace('Rebecca',generic).replace('ربیکا','پنل').replace('ربکا','پنل')
            return v.replace('پنل پنل','پنل').replace('the panel panel','the panel')
        if isinstance(v,dict): return {k:walk(x) for k,x in v.items()}
        if isinstance(v,list): return [walk(x) for x in v]
        return v
    d=walk(json.loads(p.read_text()))
    d['menu']=label;d['legal.notices']=legal
    p.write_text(json.dumps(d,ensure_ascii=False,indent='\t')+'\n')
def png(n):
    rows=[]
    for y in range(n):
        row=bytearray()
        for x in range(n):
            X,Y=(x+.5)*24/n,(y+.5)*24/n
            on=False
            for top in (4,13):
                if 3<=X<=21 and top<=Y<=top+7:
                    on |= min(X-3,21-X,Y-top,top+7-Y)<=1.4
                on |= (6.2<=X<=7.8 and top+2.7<=Y<=top+4.3) or (11<=X<=17 and abs(Y-top-3.5)<.7)
            row.extend((100,116,139,255) if on else (0,0,0,0))
        rows.append(b'\x00'+row)
    def chunk(t,data): return struct.pack('>I',len(data))+t+data+struct.pack('>I',zlib.crc32(t+data)&0xffffffff)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',n,n,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(b''.join(rows)))+chunk(b'IEND',b'')
icons=Path('dashboard/public/statics/favicon')
assert icons.is_dir()
for p in icons.glob('*.png'):
    n=struct.unpack('>I',p.read_bytes()[16:20])[0]
    assert 8<=n<=1024
    p.write_bytes(png(n))
data=png(32);(icons/'favicon.ico').write_bytes(struct.pack('<HHHBBBBHHII',0,1,1,32,32,0,0,1,32,len(data),22)+data)
(icons/'safari-pinned-tab.svg').write_text(svg+'\n')
p=Path('templates/subscription/index.html')
s=p.read_text()
assert '>Rebecca<' in s and 'id="brand-logo"' in s
s=s.replace('>Rebecca<','>Subscription<').replace('content="Rebecca"','content="Subscription"').replace('"name":"Rebecca"','"name":"Subscription"')
s,n=re.subn(r'(<div id="brand-logo"[^>]*>\s*)<svg\b.*?</svg>',lambda m:m.group(1)+svg.replace('viewBox=', 'class="h-6 w-6 text-base-content" aria-hidden="true" viewBox='),s,count=1,flags=re.S)
assert n==1
p.write_text(s)
for p in [Path('internal/app/api/docs.go'),Path('internal/app/api/openapi/openapi.json')]:
    p.write_text(p.read_text().replace('Rebecca API','Management API'))
# Keep required license, attribution and matching source in a dedicated legal page.
p=Path('dashboard/public/statics/legal-notices.html')
p.write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>Legal notices</title><meta name="viewport" content="width=device-width, initial-scale=1"><main style="max-width:680px;margin:3rem auto;padding:1rem;font:16px/1.6 system-ui"><h1>Legal notices</h1><p>Modified software release '+tag+'. Copyright and attribution are preserved in the linked license.</p><p>GNU Affero General Public License, version 3. No warranty. Recipients may convey under that license.</p><p><a href="/statics/AGPL-3.0.txt">License</a> · <a href="/statics/corresponding-source.tar.gz">Corresponding source</a></p></main></html>')
Path('dashboard/public/statics/AGPL-3.0.txt').write_bytes(Path('LICENSE').read_bytes())
print('Source patch OK; runtime identifiers and protocol definitions unchanged.')
PY
# Approved typography and contrast pass (Vazirmatn v33.003, local OFL font).
# Pin the exact font used in the tested UI; verify both archive and extracted files.
fontcache="$ROOT/tools/vazirmatn-v33.003.zip"
fontsha=0a9afd41967e6f57096a56a181a23f81a2b999b62f1f2a4e4b26736580854fdb
if ! printf '%s  %s\n' "$fontsha" "$fontcache" | sha256sum -c --status; then
  curl -fLSs --retry 2 --max-time 120 'https://github.com/rastikerdar/vazirmatn/releases/download/v33.003/vazirmatn-v33.003.zip' -o "$fontcache.new"
  printf '%s  %s\n' "$fontsha" "$fontcache.new" | sha256sum -c -
  mv -f "$fontcache.new" "$fontcache"
fi
python3 - "$fontcache" <<'PY'
from pathlib import Path
import zipfile,re,hashlib,sys
def require(condition,message):
    if not condition: raise SystemExit(message)
with zipfile.ZipFile(sys.argv[1]) as z:
    font=z.read('fonts/webfonts/Vazirmatn[wght].woff2')
    license=z.read('OFL.txt')
    require(hashlib.sha256(font).hexdigest()=='4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92','Font checksum mismatch')
    require(hashlib.sha256(license).hexdigest()=='17e355067c8284f47743a1ee3b1ef7ff684ff0601eda357f9353b10b3016ab31','Font license checksum mismatch')
    dest=Path('dashboard/public/statics/fonts')
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'Vazirmatn-VF.woff2').write_bytes(font)
    (dest/'Vazirmatn-OFL.txt').write_bytes(license)
p=Path('dashboard/src/index.scss')
s=p.read_text()
pairs=[
 ('--rb-font-stack: "Arad", "Inter", system-ui,','--rb-font-stack: "Vazirmatn", "Arad", system-ui,'),
 ('--rb-panel-text-secondary: #b8b8b8;','--rb-panel-text-secondary: #d0d0d0;'),
 ('--rb-panel-text-muted: #8a8a8a;','--rb-panel-text-muted: #a3a3a3;'),
 ('--rb-panel-text-muted: #626d7a;','--rb-panel-text-muted: #586270;'),
]
for a,b in pairs:
    require(a in s,'Upstream typography anchor missing: '+a)
    s=s.replace(a,b)
s += r'''

/* Readability pass: shared text roles, local variable font, compact UI. */
@font-face {
  font-family: "Vazirmatn";
  src: url("/statics/fonts/Vazirmatn-VF.woff2") format("woff2");
  font-style: normal;
  font-weight: 100 900;
  font-display: swap;
}

body {
  font-size: 15px;
  font-weight: 500;
  line-height: 1.6;
  font-synthesis: none;
}

:where(button, input, select, textarea) {
  font-family: inherit;
}

/* Explicit roles; keep code, small numeric badges and chart labels compact. */
:where(.text-xs, [class~="text-[12px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-sm, [class~="text-[13px]"], [class~="text-[0.8125rem]"]):not(.font-mono) {
  font-size: 15px;
}
:where([class~="text-[11px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-panel-text-muted, .text-muted-foreground):is([class~="text-[9px]"], [class~="text-[10px]"], [class~="text-[11px]"]):not(.font-mono) {
  font-size: 13px;
}
:where(.text-base):not(.font-mono) {
  font-size: 16px;
}
:where(.font-thin, .font-extralight, .font-light, .font-normal):not(.font-mono) {
  font-weight: 500;
}
:where(h1, h2, h3, h4, [role="heading"]):is(.font-bold, .font-extrabold, .font-black) {
  font-weight: 600;
}
:where(.text-gray-400, .text-gray-500, .text-slate-400, .text-slate-500) {
  color: var(--rb-panel-text-muted);
}
:where(.rb-theme-dark, .chakra-ui-dark) :where([class~="dark:text-gray-400"], [class~="dark:text-gray-500"], [class~="dark:text-slate-400"], [class~="dark:text-slate-500"]) {
  color: var(--rb-panel-text-muted);
}

/* Persian/Arabic tracking and line spacing, without modifying alignment. */
html[dir="rtl"] :where(.tracking-tight, .tracking-tighter, .tracking-wide, .tracking-wider, .tracking-widest, [class*="tracking-["]):not(.font-mono) {
  letter-spacing: 0;
}
html[dir="rtl"] :where(.text-xs, .text-sm, [class~="text-[11px]"], [class~="text-[12px]"], [class~="text-[13px]"]):not(.leading-none, .font-mono, .truncate) {
  line-height: 1.6;
}
html[dir="rtl"] :where(h1, h2, h3, h4, [role="heading"]) {
  line-height: 1.4;
  letter-spacing: 0;
}


/* Second readability pass: retain button dimensions and compact counters. */
:where(button, [role="button"], [data-slot="button"]):is(.text-sm, [class~="text-[13px]"], [class~="text-[14px]"]) {
  font-size: 14px;
}
:where(button, [role="button"], [data-slot="button"]):is(.text-xs, [class~="text-[11px]"], [class~="text-[12px]"]) {
  font-size: 13px;
}
/* Sidebar links and section labels, without expanding row heights. */
:where(aside, nav, [data-slot="sidebar"]) :is(a, button, [role="button"])[class~="text-[13px]"] {
  font-size: 15px;
}
'''
p.write_text(s)
p=Path('dashboard/src/components/AppSidebar.tsx')
s=p.read_text()
require('text-[13px]' in s,'Upstream sidebar typography changed')
s=s.replace('text-[13px]','text-[15px]').replace('text-[11px] font-bold tracking-wider','text-[13px] font-semibold tracking-wider')
p.write_text(s)
p=Path('dashboard/index.html')
s=p.read_text()
s,n=re.subn(r'\s*<link\s+rel="stylesheet"\s+href="https://fonts.googleapis.com/css2\?family=Inter:[^"]*"[^>]*?/?>','',s,count=1,flags=re.S)
require(n==1,'Upstream Inter stylesheet anchor missing')
p.write_text(s)
print('Approved typography: 15px body/navigation, 13px small text, 16px base, 14px buttons; contrast tokens applied.')
PY
# Preserve the approved username behavior and Persian subscription status defaults.
python3 - <<'PY'
from pathlib import Path
patches = {
  "dashboard/src/components/UserDialog.tsx": [
    [
      "const [randomUsernameLoading, setRandomUsernameLoading] = useState(false);",
      "const [randomUsernameLoading, setRandomUsernameLoading] = useState(false);\n\tconst generatedUsernameRef = useRef(false);"
    ],
    [
      "if (defaults.generate_username && untouched(\"username\")) {",
      "if (defaults.generate_username && untouched(\"username\") && !form.getFieldState(\"username\").isDirty) {"
    ],
    [
      "form.setValue(\"username\", result, { shouldDirty: false });",
      "generatedUsernameRef.current = true;\n\t\t\tform.setValue(\"username\", result, { shouldDirty: false, shouldValidate: true });\n\t\t\tconst input = document.getElementById(\"user-username\") as HTMLInputElement | null;\n\t\t\tif (input && document.activeElement === input) input.select();"
    ],
    [
      "form.setValue(\"username\", result, { shouldDirty: true, shouldValidate: true });",
      "generatedUsernameRef.current = !isEditing;\n\t\tform.setValue(\"username\", result, { shouldDirty: true, shouldValidate: true });"
    ],
    [
      "{...form.register(\"username\")}",
      "{...form.register(\"username\")}\n\t\t\t\t\t\tonFocus={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonClick={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonKeyDown={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current && !event.ctrlKey && !event.metaKey && !event.altKey && (event.key.length === 1 || event.key === \"Backspace\" || event.key === \"Delete\")) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonBeforeInput={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonPaste={(event) => {\n\t\t\t\t\t\t\tif (!isEditing && generatedUsernameRef.current) event.currentTarget.select();\n\t\t\t\t\t\t}}\n\t\t\t\t\t\tonChange={(event) => {\n\t\t\t\t\t\t\tgeneratedUsernameRef.current = false;\n\t\t\t\t\t\t\tvoid form.register(\"username\").onChange(event);\n\t\t\t\t\t\t}}"
    ]
  ],
  "dashboard/src/service/defaults.ts": [
    [
      "generate_username: false,",
      "generate_username: true,"
    ]
  ],
  "internal/app/defaults/defaults.go": [
    [
      "return Defaults{}, nil",
      "return Defaults{Users: Users{GenerateUsername: true}}, nil"
    ],
    [
      "var d Defaults",
      "d := Defaults{Users: Users{GenerateUsername: true}}"
    ]
  ],
  "internal/app/settings/placeholders.go": [
    [
      "\"Subscription expired\"",
      "\"اشتراک منقضی شده\""
    ],
    [
      "\"Traffic limit reached\"",
      "\"حجم اشتراک تمام شده\""
    ],
    [
      "\"Subscription disabled\"",
      "\"اشتراک غیرفعال است\""
    ]
  ],
  "internal/app/user/subscription.go": [
    [
      "\"Subscription expired\"",
      "\"اشتراک منقضی شده\""
    ],
    [
      "\"Traffic limit reached\"",
      "\"حجم اشتراک تمام شده\""
    ],
    [
      "\"Subscription disabled\"",
      "\"اشتراک غیرفعال است\""
    ]
  ]
}
for name, pairs in patches.items():
    p=Path(name); s=p.read_text()
    for a,b in pairs:
        expected = 3 if a == 'return Defaults{}, nil' else 1
        if s.count(a) != expected: raise SystemExit('Upstream changed: '+name+'; anchor: '+a[:80])
        s=s.replace(a,b)
    p.write_text(s)
print('Random username and Persian subscription status defaults applied.')
PY
).MatchString(r.Version) || !versionAtLeast(r.Version, versionSwitchFloor) {\n\t\treturn r, fmt.Errorf(\"invalid personalized release catalog\")\n\t}\n\treturn r, nil\n}\n\nfunc (c *GitHubUpdateChecker) personalStatus(ctx context.Context, current *string, now time.Time) UpdateStatus {\n\tstatus := UpdateStatus{Repo: PanelUpdateRepo, Current: current, Channel: \"latest\", CheckedAt: now.Unix()}\n\tr, err := c.personalRelease(ctx)\n\tif err != nil { status.Error = err.Error(); return status }\n\tstatus.Target = &r.Version\n\tinfo := ReleaseInfo{\"tag\": r.Version, \"name\": r.Version + \" / customization \" + fmt.Sprint(r.Revision), \"published_at\": r.Published, \"html_url\": personalReleasePage}\n\tstatus.LatestRelease = &info\n\tinstalled := strings.TrimSpace(readTextFile(\"/opt/rebecca-whitelabel/customization-revision\"))\n\tstatus.Available = current == nil || (versionAtLeast(r.Version, *current) && (IsDifferentVersion(current, &r.Version) || installed != fmt.Sprint(r.Revision)))\n\treturn status\n}\n\nfunc (c *GitHubUpdateChecker) Builds(ctx context.Context, repo string) (BuildCatalog, error) {\n\tif repo == PanelUpdateRepo {\n\t\tr, err := c.personalRelease(ctx); if err != nil { return BuildCatalog{}, err }; return BuildCatalog{Floor:r.Version, Stable:[]BuildVersion{{Version:r.Version, Channel:\"latest\", Published:r.Published, URL:personalReleasePage}}, Dev:[]BuildVersion{}}, nil\n\t}"
    ],
    [
      "func (c *GitHubUpdateChecker) statusUncached(ctx context.Context, repo string, current *string, channel string, now time.Time) UpdateStatus {",
      "func (c *GitHubUpdateChecker) statusUncached(ctx context.Context, repo string, current *string, channel string, now time.Time) UpdateStatus {\n\tif repo == PanelUpdateRepo { return c.personalStatus(ctx, current, now) }"
    ],
    [
      "command := append([]string{cli}, args...)\n\tcmd := exec.Command(command[0], command[1:]...)",
      "command := append([]string{cli}, args...)\n\tif len(args) > 0 && args[0] == \"update\" {\n\t\tsystemdRun, err := exec.LookPath(\"systemd-run\"); if err != nil { return err }\n\t\tcommand = append([]string{systemdRun, \"--unit\", \"rebecca-personal-update\", \"--collect\", \"--wait\", \"--pipe\", \"--\", \"/usr/local/bin/rebecca\"}, args...)\n\t}\n\tcmd := exec.Command(command[0], command[1:]...)"
    ]
  ],
  "dashboard/src/components/DashboardMaintenanceControls.tsx": [
    [
      "\t\t\t\t\t\t<option value=\"dev\">\n\t\t\t\t\t\t\t{t(\"dashboard.maintenance.updateChannelDev\")}\n\t\t\t\t\t\t</option>\n",
      ""
    ]
  ]
}
for name, pairs in patches.items():
    p=Path(name); s=p.read_text()
    for a,b in pairs:
        if s.count(a) != 1: raise SystemExit('Upstream changed: '+name+'; anchor: '+a[:80])
        s=s.replace(a,b)
    p.write_text(s)
print('Personal update catalog and stable-only updater applied.')
PY
# Source archive includes the modifications, not system configuration, credentials or build caches.
tar -czf "$stage/corresponding-source.tar.gz" --exclude='./dashboard/node_modules' --exclude='./dashboard/build' --exclude='./dashboard/public/tutorial-content' --exclude='./dashboard/public/statics/corresponding-source.tar.gz' --exclude='./internal/gateway/static/dashboard/build' --exclude='./dist' .
install -m 644 "$stage/corresponding-source.tar.gz" dashboard/public/statics/corresponding-source.tar.gz
(cd dashboard; npm ci --no-audit --no-fund --loglevel=error)
nice -n 10 bash scripts/build_dashboard.sh > "$stage/dashboard-build.log" 2>&1 || { tail -60 "$stage/dashboard-build.log"; exit 1; }
grep -Fq '<title>Control panel</title>' dashboard/build/index.html
test -s dashboard/build/statics/corresponding-source.tar.gz
mkdir -p internal/gateway/static/dashboard/build dist
cp -a dashboard/build/. internal/gateway/static/dashboard/build/
nice -n 10 env CGO_ENABLED=0 go build -trimpath -buildvcs=false -o dist/rebecca-server ./cmd/rebecca_gateway
# Reject a different dependency graph (e.g. unknown vendor binary).
go version -m "$reference" | grep -E '^[[:space:]]+(path|mod|dep)[[:space:]]' > "$stage/installed.metadata"
go version -m dist/rebecca-server | grep -E '^[[:space:]]+(path|mod|dep)[[:space:]]' > "$stage/staged.metadata"
if ! diff -u "$stage/installed.metadata" "$stage/staged.metadata"; then
  echo "Core build metadata differs; refusing installation." >&2
  exit 1
fi
# Isolated test using its own SQLite data and a loopback-only random high port.
smoke=$(mktemp -d /tmp/reb-ui-smoke.XXXXXX)
smoke_pid=
cleanup_smoke() {
  if [ -n "$smoke_pid" ]; then kill "$smoke_pid" 2>/dev/null || true; wait "$smoke_pid" 2>/dev/null || true; fi
  rm -rf -- "$smoke"
}
trap cleanup_smoke EXIT
install -m 755 dist/rebecca-server "$smoke/server"
mkdir "$smoke/data" "$smoke/certs" "$smoke/apps"
chown -R nobody:nogroup "$smoke"
smokeport=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
(cd "$smoke"; exec runuser -u nobody -- env -i PATH=/usr/bin:/bin HOME="$smoke" REBECCA_INSTALL_MODE=docker REBECCA_DATA_DIR="$smoke/data" REBECCA_CERT_BASE="$smoke/certs" REBECCA_EXTERNAL_APPS_BASE="$smoke/apps" REBECCA_GATEWAY_ADDR="127.0.0.1:$smokeport" SQLALCHEMY_DATABASE_URL="sqlite:///$smoke/test.sqlite3" REBECCA_SPONSOR_MANIFEST_URL=disabled "$smoke/server") >"$smoke/log" 2>&1 &
smoke_pid=$!
ok=0
for i in $(seq 1 20); do
  if curl -fsS --max-time 2 "http://127.0.0.1:$smokeport/dashboard/" > "$smoke/index.html" 2>/dev/null && grep -Fq '<title>Control panel</title>' "$smoke/index.html"; then ok=1; break; fi
  sleep 1
done
[ "$ok" = 1 ] || { tail -30 "$smoke/log"; exit 1; }
curl -fsS "http://127.0.0.1:$smokeport/statics/locales/fa.json" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["menu"]=="پنل مدیریت";assert all("Rebecca" not in v and "ربکا" not in v for v in d.values() if isinstance(v,str))'
curl -fsS "http://127.0.0.1:$smokeport/statics/legal-notices.html" > "$smoke/legal.html"
if grep -qiE 'rebecca|ربکا|ربیکا' "$smoke/legal.html"; then echo "Unexpected branding in legal landing page" >&2; exit 1; fi
curl -fsS "http://127.0.0.1:$smokeport/statics/fonts/Vazirmatn-VF.woff2" -o "$smoke/font.woff2"
printf '%s  %s\n' '4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92' "$smoke/font.woff2" | sha256sum -c -
python3 - "$smoke/index.html" "http://127.0.0.1:$smokeport" <<'PY'
import re,sys,urllib.request
from pathlib import Path
paths=re.findall(r'href="([^"\s]+\.css)"',Path(sys.argv[1]).read_text())
assert paths
css='\n'.join(urllib.request.urlopen(sys.argv[2]+'/'+x.lstrip('/')).read().decode() for x in paths).lower()
for v in ['vazirmatn-vf.woff2','#a3a3a3','#586270','#d0d0d0','font-size:15px','font-size:16px','font-size:13px']:
    assert v in css,v
print('Typography assets and CSS smoke check passed.')
PY
curl -fsSI "http://127.0.0.1:$smokeport/statics/corresponding-source.tar.gz" >/dev/null
cleanup_smoke
trap - EXIT
echo "Build and isolated smoke test passed."
if [ "$MODE" = prepare ]; then
  echo "Prepared: $stage/src/dist/rebecca-server. Production unchanged."
  exit
fi
# Never install if the panel changed during compilation.
[ "$(python3 -c 'import json;print(json.load(open("/opt/rebecca/.binary-release.json"))["tag"])')" = "$tag" ]
[ "$(sha256sum "$BIN" | awk '{print $1}')" = "$initial" ] || { echo "Panel changed during compilation; run again." >&2; exit 1; }
backup="$ROOT/backups/$tag-$(date -u +%Y%m%d%H%M%S)"
mkdir "$backup"
cp -a "$BIN" "$backup/server"
cp -a "$BASE/.env" "$backup/env"
printf '%s\n' "$tag" > "$backup/tag"
rollback_on_error() {
  local rc=$?
  trap - ERR
  echo "Deployment failed; restoring original binary and sponsor settings." >&2
  install -m 755 "$backup/server" "$BIN.restore"
  mv -f "$BIN.restore" "$BIN"
  cp -a "$backup/env" "$BASE/.env"
  systemctl restart rebecca || true
  exit "$rc"
}
trap rollback_on_error ERR
install -m 755 dist/rebecca-server "$BIN.new"
mv -f "$BIN.new" "$BIN"
python3 - "$BASE/.env" <<'PY'
import re,sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text()
s=re.sub(r'(?m)^\s*REBECCA_SPONSOR_(?:MANIFEST_URL|CACHE_DIR)\s*=.*\n?','',s)
p.write_text(s.rstrip()+'\n\nREBECCA_SPONSOR_MANIFEST_URL=disabled\nREBECCA_SPONSOR_CACHE_DIR=/var/lib/rebecca/sponsor-disabled\n')
PY
systemctl restart rebecca
health '<title>Control panel</title>'
curl -kfSs --max-time 5 --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT/statics/locales/fa.json" | python3 -c 'import json,sys;assert json.load(sys.stdin)["menu"]=="پنل مدیریت"'
curl -kfSs --max-time 10 --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT/statics/fonts/Vazirmatn-VF.woff2" -o "$stage/live-font.woff2"
printf '%s  %s\n' '4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92' "$stage/live-font.woff2" | sha256sum -c -
trap - ERR
echo "Installed neutral UI on $tag. Backup: $backup"
echo "Use Ctrl+F5 in the browser."

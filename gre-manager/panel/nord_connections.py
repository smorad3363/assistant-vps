"""Independent, opt-in Xray VMess listeners; no host route/firewall changes."""
import base64
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path
from .store import atomic_json
from . import nord_xray

BASE=Path("/var/lib/gremgr-nord/connections")
UNIT=Path("/etc/systemd/system/gremgr-nord-link@.service")
LOCK=threading.RLock()
UNIT_TEXT="""[Unit]
Description=GRE Manager NordVPN connection %i
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
DynamicUser=yes
LoadCredential=config.json:/var/lib/gremgr-nord/connections/%i/config.json
ExecStart=/opt/gremgr/nord-runtime/xray/xray run -config %d/config.json
Environment=XRAY_LOCATION_ASSET=/opt/gremgr/nord-runtime/xray
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
MemoryMax=128M
TasksMax=128
Restart=on-failure
RestartSec=5
TimeoutStopSec=5

[Install]
WantedBy=multi-user.target
"""

def run(*args,timeout=5):
    try:return subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):raise ValueError("Connection service operation failed.") from None

def unit(uid):
    if not re.fullmatch(r"[a-f0-9]{24}",uid):raise ValueError("Invalid connection.")
    return "gremgr-nord-link@"+uid+".service"

def read():
    result=[]
    if BASE.exists():
        for path in BASE.glob("*/meta.json"):
            try:
                row=json.loads(path.read_text())
                if path.parent.name==row["id"] and re.fullmatch(r"[a-f0-9]{24}",row["id"]):result.append(row)
            except (OSError,ValueError,KeyError):continue
    return result

def state(uid):
    p=run("systemctl","is-active",unit(uid),timeout=2)
    return p.stdout.strip() or "unknown"

def listing():
    with LOCK:
        result=[]
        for r in read():
            result.append({k:r[k] for k in ("id","account","country","server","hostname","domain","port","protocol","at")}|{"state":state(r["id"])})
        return result

def validate(p):
    domain=p.get("domain")
    port=p.get("port")
    if not isinstance(domain,str) or len(domain)>253:raise ValueError("Invalid output address.")
    domain=domain.strip().lower().rstrip(".")
    try:
        if not ipaddress.ip_address(domain).is_global:raise ValueError("Invalid output address.")
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?",domain):
            raise ValueError("Invalid output address.") from None
    if type(port) is not int or not 1024<=port<=65535:raise ValueError("Invalid output port.")
    return domain,port

SS_METHOD="2022-blake3-aes-256-gcm"

def config(port,client_id,wireguard,protocol="vmess"):
    if protocol=="vmess":
        settings={"clients":[{"id":client_id,"alterId":0}]}
    elif protocol=="shadowsocks":
        server_key,user_key=client_id.split(":")
        settings={"network":"tcp","method":SS_METHOD,"password":server_key,"clients":[{"password":user_key}]}
    else:raise ValueError("Invalid output protocol.")
    return {"log":{"loglevel":"warning"},"inbounds":[{"tag":"proxy-in","listen":"0.0.0.0","port":port,"protocol":protocol,
              "settings":settings,"streamSettings":{"network":"tcp","security":"none"}}],
            "outbounds":[wireguard]}

def output(row,client_id):
    protocol=row.get("protocol","vmess")
    settings={"address":row["domain"],"port":row["port"]}
    if protocol=="shadowsocks":settings.update(method=SS_METHOD,password=client_id)
    else:settings.update(id=client_id,security="auto")
    return {"tag":"nord-"+row["id"][:8],"protocol":protocol,"settings":settings,
            "streamSettings":{"network":"tcp","security":"none"}}

def credential(protocol):
    if protocol=="vmess":return str(uuid.uuid4())
    if protocol=="shadowsocks":return ":".join(base64.b64encode(os.urandom(32)).decode() for _ in range(2))
    raise ValueError("Invalid output protocol.")

def ensure_unit():
    if UNIT.exists():
        if UNIT.read_text()!=UNIT_TEXT:raise ValueError("Existing connection service requires review.")
    else:
        UNIT.write_text(UNIT_TEXT);UNIT.chmod(0o644)
        if run("systemctl","daemon-reload").returncode:raise ValueError("Connection service operation failed.")

def create(account,country,selected,wireguard,p):
    if not nord_xray.installed():raise ValueError("Install Xray first.")
    if p.get("confirm") is not True:raise ValueError("Confirm connection.")
    domain,port=validate(p)
    protocol=p.get("protocol","vmess")
    if protocol not in ("vmess","shadowsocks"):raise ValueError("Invalid output protocol.")
    with LOCK:
        rows=read()
        if len(rows)>=6:raise ValueError("Local connection limit reached.")
        if sum(r["account"]==account for r in rows)>=10:raise ValueError("Account connection limit reached.")
        if any(r["port"]==port for r in rows):raise ValueError("Output port already used.")
        if any(r["account"]==account and r["server"]==selected["id"] for r in rows):raise ValueError("Account server already used.")
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            try:sock.bind(("0.0.0.0",port))
            except OSError:raise ValueError("Output port already used.") from None
        available=next((int(x.split()[1]) for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:")),0)
        if available<150*1024:raise ValueError("Insufficient memory for Xray.")
        uid=uuid.uuid4().hex[:24];client_id=credential(protocol)
        row={"id":uid,"account":account,"country":country,"server":selected["id"],"hostname":selected["hostname"],
             "domain":domain,"port":port,"protocol":protocol,"at":int(time.time())}
        BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
        path=BASE/uid;path.mkdir(mode=0o700)
        service=unit(uid)
        try:
            atomic_json(path/"config.json",config(port,client_id,wireguard,protocol))
            atomic_json(path/"meta.json",row)
            binary=str(nord_xray.RUNTIME/"xray"/"xray")
            if run(binary,"run","-test","-config",str(path/"config.json")).returncode:
                raise ValueError("Xray configuration rejected.")
            ensure_unit()
            if run("systemctl","enable","--now",service,timeout=8).returncode:raise ValueError("Connection service start failed.")
            for _ in range(12):
                if state(uid)=="active":
                    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                        sock.settimeout(.2)
                        if sock.connect_ex(("127.0.0.1",port))==0:return output(row,client_id)
                time.sleep(.2)
            raise ValueError("Connection listener failed.")
        except Exception:
            import shutil
            try:
                stopped=run("systemctl","disable","--now",service,timeout=8)
                if stopped.returncode==0 or state(uid) not in ("active","activating","deactivating"):
                    shutil.rmtree(path,ignore_errors=True)
            except Exception:pass
            raise

def export(uid,account):
    with LOCK:
        row=next((r for r in read() if r["id"]==uid and r["account"]==account),None)
        if not row:raise ValueError("Select connection.")
        data=json.loads((BASE/uid/"config.json").read_text())
        settings=data["inbounds"][0]["settings"]
        secret=settings["password"]+":"+settings["clients"][0]["password"] if row["protocol"]=="shadowsocks" else settings["clients"][0]["id"]
        return output(row,secret)

def delete(uid,account):
    import shutil
    with LOCK:
        row=next((r for r in read() if r["id"]==uid and r["account"]==account),None)
        if not row:raise ValueError("Select connection.")
        if run("systemctl","disable","--now",unit(uid),timeout=8).returncode:
            raise ValueError("Connection service stop failed.")
        if state(uid) in ("active","activating","deactivating"):raise ValueError("Connection service stop failed.")
        shutil.rmtree(BASE/uid)
        return True

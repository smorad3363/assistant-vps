"""Isolated NordLynx pilot. No production forwarding or default-route changes."""
import base64, grp, ipaddress, json, os, re, socket, socketserver, subprocess, threading, time, urllib.parse, urllib.request, urllib.error
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from statistics import median
from .store import atomic_json
from .web import RPC
from . import nord_monitor
from . import nord_policy
from . import nord_subscription
from . import nord_exitcheck
from . import nord_xray
from . import nord_history
from . import nord_connections
from . import nord_account_info as account_info

BASE = Path("/var/lib/gremgr-nord")
SOCK = Path("/run/gremgr-nord/control.sock")
NS = "gmnord-test"
IFACE = "gmnord0"
API = "https://api.nordvpn.com"
LOCK = threading.Lock()
CACHE = {}
PROBE_LOCK = threading.Lock()
ROUTES = {"nord.status", "nord.credentials", "nord.countries", "nord.servers", "nord.test", "nord.clear", "nord.probeCountries", "nord.probeServers", "nord.accountInfo","nord.export","nord.monitor","nord.policy","nord.subscriptionRetry","nord.xrayInstall","nord.linkCreate","nord.linkExport","nord.linkDelete","nord.qualityHistory"}

def key(value):
    try:
        if not isinstance(value, str) or len(value) != 44 or len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError()
        if not any(base64.b64decode(value)):
            raise ValueError()
        return value
    except Exception:
        raise ValueError("Invalid WireGuard key.") from None

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def fetch(path, token=None):
    req = urllib.request.Request(API + path, headers={"Accept":"application/json"})
    if token is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(("token:"+token).encode()).decode())
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=10) as r:
            raw = r.read(12*1024*1024+1)
        if len(raw) > 12*1024*1024:
            raise ValueError()
        return json.loads(raw)
    except urllib.error.HTTPError as e:
        raise ValueError("NordVPN API HTTP " + str(e.code)) from None
    except Exception:
        raise ValueError("NordVPN API unavailable or invalid response.") from None

def cmd(*args, timeout=4, input=None, check=True):
    try:
        p = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("Network test timed out.") from None
    if check and p.returncode:
        raise ValueError("Network operation failed: " + args[0] + " " + args[1])
    return p

def servers(country):
    if not isinstance(country, int) or not 1 <= country <= 10000:
        raise ValueError("Invalid country.")
    old = CACHE.get(country)
    if old and time.monotonic()-old[0] < 180:
        return old[1]
    q = urllib.parse.urlencode({"limit":0,"filters[servers_technologies][id]":35,"filters[country_id]":country})
    data = fetch("/v2/servers?"+q)
    cities = {loc["id"]:loc.get("country",{}).get("city",{}).get("name","") for loc in data.get("locations",[])}
    rows = []
    for s in data.get("servers",[]):
        if s.get("status") != "online": continue
        tech = next((t for t in s.get("technologies",[]) if t.get("id")==35 and t.get("status")=="online"),{})
        pub = next((m.get("value") for m in tech.get("metadata",[]) if m.get("name")=="public_key"),None)
        try:
            pub=key(pub)
            endpoint=ipaddress.IPv4Address(s["station"])
            if not endpoint.is_global: continue
            host=s["hostname"]
            if not re.fullmatch(r"[a-z0-9-]+\.nordvpn\.com",host): continue
            rows.append({"id":int(s["id"]), "name":str(s["name"]), "hostname":host,
                         "city":cities.get(next(iter(s.get("location_ids",[])),None),""), "load":int(s["load"]),
                         "endpoint":str(endpoint), "public_key":pub})
        except (ValueError,TypeError,KeyError): continue
    rows.sort(key=lambda s:(s["load"],s["id"]))
    CACHE[country]=(time.monotonic(),rows)
    return rows

def probe(row, quick=False):
    # 20 observations over ~7 seconds; never equate ICMP with VPN availability.
    result={"id":row["id"],"load":row["load"],"host":row["hostname"],
            "city":row["city"],"ping":None,"p95":None,"jitter":None,"loss":None,
            "sent":0,"received":0,"status":"unknown","at":int(time.time())}
    try:
        addr=str(ipaddress.IPv4Address(row["endpoint"]))
        if not ipaddress.IPv4Address(addr).is_global: return result
        env={**os.environ,"LC_ALL":"C"}
        count=5 if quick else 20
        p=subprocess.run(["ping","-4","-n","-c",str(count),"-i","0.25" if quick else "0.35","-W","2","-w","4" if quick else "10",addr],
                         capture_output=True,text=True,timeout=12,env=env)
        counts=re.search(r"(\d+) packets transmitted, (\d+) received",p.stdout)
        if not counts: return result
        sent,received=map(int,counts.groups())
        values=[float(v) for v in re.findall(r"time[=<]([0-9.]+) ms",p.stdout)]
        result.update(sent=sent,received=received,loss=round(100*(sent-received)/sent,2) if sent else None,at=int(time.time()))
        if values:
            ordered=sorted(values)
            result.update(ping=round(median(values),2),
                          p95=round(ordered[max(0,(95*len(ordered)+99)//100-1)],2),
                          jitter=round(median([abs(a-b) for a,b in zip(values,values[1:])]),2) if len(values)>1 else None,
                          status="ok" if sent==count and received>=2 else "partial")
        else: result["status"]="no_reply" if sent else "unknown"
    except (OSError,ValueError,subprocess.TimeoutExpired): pass
    try:nord_history.record(result)
    except Exception:pass
    return result

def quality_key(r):
    return (0 if r["status"]=="ok" else 1,r["loss"] if r["loss"] is not None else 101,
            r["p95"] if r["p95"] is not None else 1e9,
            r["jitter"] if r["jitter"] is not None else 1e9,r["load"])


def samples(rows):
    chosen=[]; cities=set()
    for row in rows:
        if row["city"] not in cities:
            chosen.append(row); cities.add(row["city"])
        if len(chosen)==3: return chosen
    for row in rows:
        if row not in chosen: chosen.append(row)
        if len(chosen)==3: break
    return chosen

def probe_countries(ids):
    if not isinstance(ids,list) or not 1<=len(ids)<=2 or len(set(ids))!=len(ids) or any(type(i) is not int or not 1<=i<=10000 for i in ids):
        raise ValueError("Invalid country batch.")
    if not PROBE_LOCK.acquire(blocking=False): raise ValueError("Quality test already running.")
    try:
        def load(i):
            try: return i,samples(servers(i)),None
            except Exception: return i,[],"api_error"
        with ThreadPoolExecutor(max_workers=4) as pool:
            groups=list(pool.map(load,ids))
        work=[(i,r) for i,rs,_ in groups for r in rs]
        with ThreadPoolExecutor(max_workers=6) as pool:
            results=list(pool.map(lambda item:probe(item[1]),work))
        out=[]
        for i,rows,error in groups:
            measurements=[r for (ci,_),r in zip(work,results) if ci==i]
            ok=[r for r in measurements if r["status"]=="ok"]
            best=min(ok,key=quality_key) if ok else None
            out.append({"country":i,"sampled":len(rows),"reachable":len(ok),"best":best,"measurements":measurements,
                        "median_ping":round(median([r["ping"] for r in ok]),2) if ok else None,
                        "status":"ok" if ok else error or ("no_reply" if measurements else "no_servers")})
        return out
    finally: PROBE_LOCK.release()

def probe_servers(country,ids,quick=False):
    if type(country) is not int or not isinstance(ids,list) or not 1<=len(ids)<=(12 if quick else 6) or len(set(ids))!=len(ids) or any(type(i) is not int for i in ids):
        raise ValueError("Invalid server batch.")
    if not PROBE_LOCK.acquire(blocking=False): raise ValueError("Quality test already running.")
    try:
        allowed={s["id"]:s for s in servers(country)}
        if any(i not in allowed for i in ids): raise ValueError("Select an available server.")
        with ThreadPoolExecutor(max_workers=12 if quick else 6) as pool:
            return list(pool.map(lambda row:probe(row,quick),[allowed[i] for i in ids]))
    finally: PROBE_LOCK.release()

def cleanup():
    cmd("ip","netns","delete",NS,check=False)
    cmd("ip","link","delete",IFACE,check=False)

def test(country, sid, priv):
    if not priv: raise ValueError("Save credentials first.")
    selected=next((s for s in servers(country) if s["id"]==sid),None)
    if not selected: raise ValueError("Select an available server.")
    if not LOCK.acquire(blocking=False): raise ValueError("Test already running.")
    made_ns=False
    made_if=False
    try:
        if Path("/run/netns",NS).exists() or Path("/sys/class/net",IFACE).exists():
            raise ValueError("Test namespace or interface already exists.")
        # Resolve before entering the isolated namespace. TLS still validates hostname.
        targets=nord_exitcheck.resolve_targets()
        if not targets:raise ValueError("No HTTPS test target available.")
        cmd("ip","netns","add",NS); made_ns=True
        cmd("ip","link","add",IFACE,"type","wireguard"); made_if=True
        cmd("ip","link","set",IFACE,"netns",NS); made_if=False
        prefix=("ip","netns","exec",NS)
        cmd(*prefix,"wg","set",IFACE,"private-key","/dev/stdin","peer",selected["public_key"],"endpoint",selected["endpoint"]+":51820","allowed-ips","0.0.0.0/0","persistent-keepalive","5",input=priv+"\n")
        cmd(*prefix,"ip","address","add","10.5.0.2/32","dev",IFACE)
        cmd(*prefix,"ip","link","set",IFACE,"mtu","1420","up")
        cmd(*prefix,"ip","link","set","lo","up")
        cmd(*prefix,"ip","route","add","default","dev",IFACE)
        start=time.monotonic()
        def request(host,address):
            return cmd(*prefix,"curl","--ipv4","--noproxy","*","--silent","--show-error","--fail","--connect-timeout","4","--max-time","6","--resolve",host+":443:"+address,"https://"+host,timeout=7,check=False)
        def handshake():
            fields=cmd(*prefix,"wg","show",IFACE,"latest-handshakes").stdout.strip().split()
            return int(fields[-1]) if fields else 0
        exit_ip,stamp,verified_host=nord_exitcheck.verify(targets,request,handshake)
        if not stamp:
            raise ValueError("NordLynx handshake failed: "+selected["hostname"])
        if not exit_ip:
            raise ValueError("HTTPS failed after handshake: "+selected["hostname"])
        return {"ok":True,"server":selected["hostname"],"exit_ip":exit_ip,"elapsed_ms":round((time.monotonic()-start)*1000),"handshake":stamp,"verified_host":verified_host}
    finally:
        if made_ns: cmd("ip","netns","delete",NS,check=False)
        if made_if: cmd("ip","link","delete",IFACE,check=False)
        LOCK.release()

from datetime import date, datetime
from zoneinfo import ZoneInfo
import secrets
ACCOUNTS=threading.RLock()

def load_accounts():
    path=BASE/"credentials.json"
    if not path.exists(): return {}
    data=json.loads(path.read_text())
    if "accounts" in data: return data["accounts"]
    return {"legacy":dict(account_info.read(),private_key=key(data["private_key"]))}

def save(rows):
    atomic_json(BASE/"credentials.json",{"accounts":rows})
    (BASE/"account-info.json").unlink(missing_ok=True)

def details(p,rows,uid):
    name=p.get("name")
    if not isinstance(name,str) or not 1<=len(name.strip())<=60 or any(ord(c)<32 for c in name):
        raise ValueError("Invalid account name.")
    if any(i!=uid and r["name"]==name.strip() for i,r in rows.items()): raise ValueError("Duplicate name")
    expiry=p.get("expires",rows.get(uid,{}).get("expires")) or None
    if expiry:
        try: expiry=date.fromisoformat(expiry).isoformat()
        except (ValueError,TypeError): raise ValueError("Invalid expiry date.") from None
    return dict(name=name.strip(),expires=expiry)

def status(rows,uid):
    now=datetime.now(ZoneInfo("Asia/Tehran"))
    connections=nord_connections.listing()
    def public(i,r):
        sub=nord_subscription.public(r)
        expiry=nord_subscription.expiry_details(sub,r.get("expires"),now)
        return dict(id=i,name=r["name"],**expiry,
                    last_test=r.get("last_test"),official_limit=10,persistent_connections=sum(c["account"]==i and c["state"]=="active" for c in connections),monitor=nord_monitor.summary(i),subscription=sub,policy=nord_policy.summary(i))
    items=[public(i,r) for i,r in rows.items()]
    active=next((x for x in items if x["id"]==uid),items[0] if items else None)
    return dict(configured=bool(items),mode="isolated-test",accounts=items,account_info=active,xray=nord_xray.status(),connections=connections)

def dispatch(route,p):
    if route=="nord.xrayInstall":
        if p.get("confirm") is not True:raise ValueError("Confirm Xray installation.")
        nord_xray.install()
        return nord_xray.status()
    uid=p.get("account")
    if route=="nord.credentials":
        mode=p.get("mode")
        token=None
        if mode=="token":
            token=p.get("value")
            if not isinstance(token,str) or not 8<=len(token)<=512 or any(ord(c)<33 or ord(c)>126 for c in token):
                raise ValueError("Invalid access token.")
            private=key(fetch("/v1/users/services/credentials",token).get("nordlynx_private_key"))
        elif mode=="key": private=key(p.get("value"))
        else: raise ValueError("Invalid credential mode.")
        private=base64.b64encode(base64.b64decode(private)).decode()
        with ACCOUNTS:
            rows=load_accounts()
            if any(r["private_key"]==private for r in rows.values()): raise ValueError("Duplicate key")
            uid=secrets.token_hex(12)
            rows[uid]=dict(details(p,rows,uid),private_key=private)
            if token:
                rows[uid].update(access_token=token,subscription_next=0)
            save(rows)
            return status(rows,uid)
    if route=="nord.countries":
        return [{"id":int(c["id"]),"name":str(c["name"]),"code":str(c["code"])} for c in fetch("/v1/servers/countries") if c.get("serverCount",0)>0]
    if route=="nord.servers":
        return [{k:v for k,v in s.items() if k!="public_key"} for s in servers(p.get("country"))]
    if route=="nord.probeCountries": return probe_countries(p.get("ids"))
    if route=="nord.probeServers": return probe_servers(p.get("country"),p.get("ids"),p.get("quick") is True)
    if route=="nord.qualityHistory":
        country,sid=p.get("country"),p.get("server")
        if type(country) is not int or type(sid) is not int or not any(x["id"]==sid for x in servers(country)):
            raise ValueError("Select an available server.")
        if p.get("track") is True:nord_history.track(country,sid)
        return nord_history.summary(sid)


    if route=="nord.accountInfo" and p.get("access_token"):
        token=p.get("access_token")
        if not isinstance(token,str) or not 8<=len(token)<=512 or any(ord(c)<33 or ord(c)>126 for c in token):
            raise ValueError("Invalid access token.")
        # Verify the newly supplied token belongs to this account. Never change its existing key.
        verified=key(fetch("/v1/users/services/credentials",token).get("nordlynx_private_key"))
        with ACCOUNTS:
            rows=load_accounts()
            if uid not in rows:raise ValueError("Select account")
            row=rows[uid]
            if base64.b64decode(verified)!=base64.b64decode(row["private_key"]):
                raise ValueError("Token does not match account")
            row.update(details(p,rows,uid))
            row.update(access_token=token,subscription_next=0,subscription_check=None)
            save(rows)
            return status(rows,uid)
    with ACCOUNTS:
        rows=load_accounts()
        if route=="nord.status": return status(rows,uid)
        if uid not in rows: raise ValueError("Select account")
        if route=="nord.subscriptionRetry":
            row=rows[uid]
            sub=nord_subscription.public(row)
            if not sub["configured"]:raise ValueError("Access token required.")
            now=int(time.time())
            last=sub.get("last") or {}
            if now-last.get("at",0)>=30 and (sub.get("next") or 0)>now:
                row["subscription_next"]=now
                save(rows)
            return status(rows,uid)
        if route in ("nord.clear","nord.accountInfo"):
            if route=="nord.clear":
                if any(c["account"]==uid for c in nord_connections.read()):raise ValueError("Account has connections.")
                del rows[uid]
                nord_monitor.delete(uid)
                nord_policy.delete(uid)
            else: rows[uid].update(details(p,rows,uid))
            save(rows)
            return status(rows,uid)
        if route=="nord.linkExport":return nord_connections.export(p.get("connection"),uid)
        if route=="nord.linkDelete":
            if p.get("confirm") is not True:raise ValueError("Confirm connection deletion.")
            nord_connections.delete(p.get("connection"),uid)
            return status(rows,uid)
        if route=="nord.monitor": return nord_monitor.configure(uid,p,servers)
        if route=="nord.policy": return nord_policy.configure(uid,p,servers)
        priv=rows[uid]["private_key"]
    country,sid=p.get("country"),p.get("server")
    if route=="nord.linkCreate":
        monitor=nord_monitor.summary(uid)
        if monitor["enabled"] and monitor["country"]==country and monitor["server"]==sid:raise ValueError("Reserved monitoring server.")
        server=next((x for x in servers(country) if x["id"]==sid),None)
        if not server:raise ValueError("Select server.")
        peer=dict(publicKey=server["public_key"],endpoint=server["endpoint"]+":51820",allowedIPs=["0.0.0.0/0"],keepAlive=25)
        wireguard=dict(tag="nord-exit",protocol="wireguard",settings=dict(secretKey=priv,address=["10.5.0.2/32"],mtu=1420,noKernelTun=True,peers=[peer]))
        with ACCOUNTS:
            if uid not in load_accounts():raise ValueError("Select account.")
            return nord_connections.create(uid,country,server,wireguard,p)
    if route=="nord.test" and any(c["account"]==uid and c["server"]==sid for c in nord_connections.read()):
        raise ValueError("Account server already used.")
    if route=="nord.export":
        if any(c["account"]==uid and c["server"]==sid for c in nord_connections.read()):raise ValueError("Account server already used.")
        monitor=nord_monitor.summary(uid)
        if monitor["enabled"] and monitor["country"]==country and monitor["server"]==sid:
            raise ValueError("Reserved monitoring server.")
        server=next((x for x in servers(country) if x["id"]==sid),None)
        if not server or p.get("confirm") is not True: raise ValueError("Confirm selection")
        peer=dict(publicKey=server["public_key"],endpoint=server["endpoint"]+":51820",allowedIPs=["0.0.0.0/0"],keepAlive=25)
        return dict(tag="nord-"+server["hostname"].split(".")[0]+"-"+uid[:8],protocol="wireguard",
                    settings=dict(secretKey=priv,address=["10.5.0.2/32"],mtu=1420,noKernelTun=True,peers=[peer]))
    if route!="nord.test": raise ValueError("Unknown route.")
    result=None
    try:
        result=test(country,sid,priv)
        return result
    except ValueError as e:
        if str(e).startswith(("NordLynx handshake failed: ","HTTPS failed after handshake: ")):
            result=dict(ok=False,server=str(e).split(": ")[1],reason="https" if str(e).startswith("HTTPS") else "handshake")
        raise
    finally:
        if result is not None:
            with ACCOUNTS:
                rows=load_accounts()
                if uid in rows:
                    old=rows[uid].get("last_test") or {}
                    now=int(time.time())
                    repeated=(result.get("reason")=="handshake" and old.get("reason")=="handshake"
                              and old.get("server")!=result.get("server") and 0<=now-old.get("at",0)<300)
                    rows[uid]["last_test"]=dict(ok=result["ok"],at=now,server=result.get("server"),
                        elapsed_ms=result.get("elapsed_ms"),reason=result.get("reason"),multiple=repeated)
                    save(rows)

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(30)
            raw=self.rfile.readline(65537)
            if len(raw)>65536: raise ValueError("Request too large.")
            r=json.loads(raw)
            route=r.get("route")
            if route not in ROUTES: raise ValueError("Unknown route.")
            auth=RPC("/run/gremgr/control.sock").request("auth.check",{},r.get("token"),r.get("csrf"),r.get("peer","local"))
            if not auth.get("ok"):
                reply={"ok":False,"code":"auth","error":"Authentication required."}
            else: reply={"ok":True,"result":dispatch(route,r.get("payload",{}))}
        except ValueError as e: reply={"ok":False,"code":"nord","error":str(e)[:160]}
        except Exception: reply={"ok":False,"code":"nord","error":"NordVPN pilot operation failed."}
        self.wfile.write(json.dumps(reply,ensure_ascii=False).encode()+b"\n")

class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True

def main():
    BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
    SOCK.unlink(missing_ok=True)
    with Server(str(SOCK),Handler) as server:
        os.chown(SOCK,0,grp.getgrnam("gremgr").gr_gid)
        os.chmod(SOCK,0o660)
        threading.Thread(target=nord_monitor.loop,args=(dispatch,),daemon=True,name="nord-hourly").start()
        threading.Thread(target=nord_subscription.loop,args=(load_accounts,save,ACCOUNTS),daemon=True,name="nord-subscription").start()
        threading.Thread(target=nord_policy.loop,args=(servers,probe,PROBE_LOCK),daemon=True,name="nord-policy").start()
        threading.Thread(target=nord_history.loop,args=(servers,probe,PROBE_LOCK),daemon=True,name="nord-quality-history").start()
        server.serve_forever()

if __name__=="__main__": main()

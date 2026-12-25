"""Conservative endpoint evaluation. Does not apply or restart a production tunnel."""
from pathlib import Path
import json
import threading
import time
from .store import atomic_json

BASE=Path("/var/lib/gremgr-nord")
LOCK=threading.RLock()
HOUR=3600
MIN_BAD=6*HOUR
MAX_GAP=HOUR+600

def read():
    p=BASE/"selection-policy.json"
    return json.loads(p.read_text()) if p.exists() else {}

def save(rows):
    atomic_json(BASE/"selection-policy.json",rows)

def summary(uid):
    with LOCK:
        return read().get(uid,{"mode":"manual"})

def configure(uid,p,servers):
    mode=p.get("mode")
    if mode not in ("manual","stable"):raise ValueError("Invalid selection mode.")
    if mode=="manual":
        with LOCK:
            rows=read();rows[uid]={"mode":"manual"};save(rows)
        return summary(uid)
    country,sid=p.get("country"),p.get("server")
    if type(country) is not int or type(sid) is not int:raise ValueError("Select an available server.")
    selected=next((x for x in servers(country) if x["id"]==sid),None)
    if not selected:raise ValueError("Select an available server.")
    with LOCK:
        rows=read()
        old=rows.get(uid,{})
        if old.get("mode")=="stable" and old.get("country")==country and old.get("server")==sid:return old
        rows[uid]={"mode":"stable","country":country,"server":sid,"hostname":selected["hostname"],
                   "city":selected["city"],"next":int(time.time()),"state":"waiting","bad_count":0,
                   "revision":time.time_ns()}
        save(rows)
        return rows[uid]

def delete(uid):
    with LOCK:
        rows=read()
        if uid in rows:
            rows.pop(uid);save(rows)

def classify(r,baseline):
    # ICMP no response is evidence of poor reachability, not proof of VPN outage.
    if r.get("sent")!=20:return None
    if r.get("status")=="no_reply":return "no_reply"
    if r.get("loss") is not None and r["loss"]>=10:return "loss"
    if r.get("status")!="ok" or r.get("p95") is None:return None
    if baseline is not None and r["p95"]>=max(100,baseline*2):return "latency"
    return "healthy"

def observe(row,r,now):
    row=dict(row)
    verdict=classify(r,row.get("baseline"))
    previous=row.get("last",{}).get("at")
    if not isinstance(previous,(int,float)) or now-previous>MAX_GAP or now-previous<0:
        row["bad_since"]=None;row["bad_count"]=0
    row["last"]={k:r.get(k) for k in ("ping","p95","loss","jitter","load","status","sent")}
    row["last"]["at"]=now;row["next"]=now+HOUR
    row.pop("candidate",None)
    if verdict=="healthy":
        row["state"]="healthy";row["bad_since"]=None;row["bad_count"]=0
        base=row.get("baseline")
        row["baseline"]=r["p95"] if base is None else round(base*.8+r["p95"]*.2,2)
    elif verdict is None:
        row["state"]="unknown";row["bad_since"]=None;row["bad_count"]=0
    else:
        if row.get("bad_since") is None:row["bad_since"]=now
        row["bad_count"]=row.get("bad_count",0)+1
        row["state"]="candidate_due" if now-row["bad_since"]>=MIN_BAD and row["bad_count"]>=7 else "degraded"
    return row

def suitable(r,current,baseline):
    if r.get("status")!="ok" or r.get("sent")!=20 or r.get("loss") is None or r["loss"]>3:return False
    if r.get("p95") is None or r.get("load",100)>=80:return False
    if current.get("p95") is not None and current.get("loss",0)<10:
        return r["p95"]<=current["p95"]*.7
    return baseline is None or r["p95"]<=max(150,baseline*1.5)

def evaluate_candidates(row,available,probe):
    others=[x for x in available if x["id"]!=row["server"]]
    groups=[[x for x in others if x["city"]==row["city"]],[x for x in others if x["city"]!=row["city"]]]
    for group in groups:
        tested=[]
        for x in sorted(group,key=lambda a:a["load"])[:3]:
            r=probe(x)
            if suitable(r,row["last"],row.get("baseline")):
                tested.append((x,r))
        if tested:
            x,r=min(tested,key=lambda p:(p[1]["loss"],p[1]["p95"],p[1]["jitter"] or 0,p[0]["load"]))
            return {"server":x["id"],"hostname":x["hostname"],"city":x["city"],
                    "ping":r["ping"],"p95":r["p95"],"loss":r["loss"],"load":x["load"],
                    "at":int(time.time()),"verification":"icmp_only"}
    return None

def run_due(servers,probe,probe_lock):
    with LOCK:
        due=[(i,r) for i,r in read().items() if r.get("mode")=="stable" and r.get("next",0)<=time.time()]
    for uid,row in due:
        if not probe_lock.acquire(blocking=False):return
        try:
            available=servers(row["country"])
            current=next((x for x in available if x["id"]==row["server"]),None)
            now=int(time.time())
            measured=probe(current) if current else {"status":"unknown","sent":0}
            updated=observe(row,measured,now)
            if updated["state"]=="candidate_due":
                updated["candidate"]=evaluate_candidates(updated,available,probe)
                updated["state"]="candidate_ready" if updated["candidate"] else "no_candidate"
        except Exception:
            updated=observe(row,{"status":"unknown","sent":0},int(time.time()))
        finally:probe_lock.release()
        with LOCK:
            rows=read()
            if rows.get(uid,{}).get("revision")==row["revision"]:
                rows[uid]=updated;save(rows)

def loop(servers,probe,probe_lock):
    while True:
        try:run_due(servers,probe,probe_lock)
        except Exception:pass
        time.sleep(20)

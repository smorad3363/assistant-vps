"""Hourly isolated account checks against an explicitly reserved test server."""
from pathlib import Path
import json
import threading
import time
from .store import atomic_json

BASE=Path("/var/lib/gremgr-nord")
LOCK=threading.RLock()
RUNNING=set()

def read():
    path=BASE/"monitor.json"
    return json.loads(path.read_text()) if path.exists() else {}

def save(rows):
    atomic_json(BASE/"monitor.json",rows)

def summary(uid):
    with LOCK:
        row=read().get(uid,{})
        return {"enabled":bool(row.get("enabled")),"country":row.get("country"),
                "server":row.get("server"),"hostname":row.get("hostname"),
                "last":row.get("last"),"next":row.get("next"),"running":uid in RUNNING}

def configure(uid,p,servers):
    if p.get("enabled") is False:
        with LOCK:
            rows=read()
            if uid in rows:
                rows[uid]["enabled"]=False
                save(rows)
        return summary(uid)
    if p.get("reserved") is not True:
        raise ValueError("Confirm dedicated test server.")
    country,sid=p.get("country"),p.get("server")
    row=next((x for x in servers(country) if x["id"]==sid),None)
    if not row: raise ValueError("Select an available server.")
    with LOCK:
        rows=read()
        if uid in RUNNING: raise ValueError("Test already running.")
        rows[uid]={"enabled":True,"country":country,"server":sid,"hostname":row["hostname"],
                   "next":int(time.time()),"last":None}
        save(rows)
    return summary(uid)

def delete(uid):
    with LOCK:
        rows=read()
        if uid in rows:
            rows.pop(uid)
            save(rows)

def run_due(dispatch):
    accounts={x["id"] for x in dispatch("nord.status",{}).get("accounts",[])}
    now=int(time.time())
    with LOCK:
        rows=read()
        due=[(uid,dict(r)) for uid,r in rows.items() if uid in accounts and r.get("enabled") and r.get("next",0)<=now and uid not in RUNNING]
    for uid,row in due:
        with LOCK:
            current=read().get(uid,{})
            if not current.get("enabled") or current.get("server")!=row["server"]:continue
            RUNNING.add(uid)
        values=[]; attempts=0
        try:
            for _ in range(3):
                with LOCK:
                    if not read().get(uid,{}).get("enabled"):break
                try:
                    res=dispatch("nord.test",{"account":uid,"country":row["country"],"server":row["server"]})
                    attempts+=1
                    if res.get("ok"):values.append(int(res["elapsed_ms"]))
                except ValueError as e:
                    if "handshake failed" in str(e) or "HTTPS failed" in str(e):
                        attempts+=1
                    else:break
                except Exception:break
            with LOCK:
                rows=read();current=rows.get(uid)
                if current and current.get("server")==row["server"]:
                    if attempts:
                        current["last"]={"at":int(time.time()),"attempts":attempts,"success":len(values),
                                         "avg_ms":round(sum(values)/len(values)) if values else None}
                    current["next"]=int(time.time())+(3600 if attempts else 300)
                    save(rows)
        finally:
            with LOCK:RUNNING.discard(uid)

def loop(dispatch):
    while True:
        try:run_due(dispatch)
        except Exception:pass
        time.sleep(20)

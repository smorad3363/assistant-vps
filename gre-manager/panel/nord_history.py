"""Bounded ICMP sample history. Does not change network or connection settings."""
import sqlite3
import time
from pathlib import Path
from statistics import mean

BASE=Path("/var/lib/gremgr-nord")
WINDOW=86400
INTERVAL=300
MAX_TRACKED=12

def db():
    BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
    conn=sqlite3.connect(BASE/"quality-history.sqlite3",timeout=3)
    conn.execute("CREATE TABLE IF NOT EXISTS samples (server INTEGER, bucket INTEGER, at INTEGER, sent INTEGER, received INTEGER, ping REAL, p95 REAL, jitter REAL, load REAL, status TEXT, score REAL, PRIMARY KEY(server,bucket))")
    conn.execute("CREATE TABLE IF NOT EXISTS tracked (server INTEGER PRIMARY KEY,country INTEGER, touched INTEGER,next INTEGER)")
    return conn

def score(r):
    if r.get("status")=="no_reply" and r.get("sent",0)>=5:return 0
    if r.get("status")!="ok" or r.get("sent",0)<5 or r.get("p95") is None or r.get("loss") is None:return None
    return round(max(0,100-min(100,r["loss"]*2.5)-min(45,r["p95"]/5)-min(20,(r["jitter"] if r.get("jitter") is not None else 20)*1.5)-min(15,(r["load"] if r.get("load") is not None else 100)*.15)))

def record(r):
    if not isinstance(r.get("id"),int) or not r.get("sent"):return
    now=int(r.get("at") or time.time())
    with db() as c:
        c.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(server,bucket) DO UPDATE SET at=excluded.at,sent=excluded.sent,received=excluded.received,ping=excluded.ping,p95=excluded.p95,jitter=excluded.jitter,load=excluded.load,status=excluded.status,score=excluded.score WHERE excluded.sent>=samples.sent",(r["id"],now//INTERVAL,now,r["sent"],r.get("received",0),r.get("ping"),r.get("p95"),r.get("jitter"),r.get("load"),r.get("status"),score(r)))

def track(country,sid):
    now=int(time.time())
    with db() as c:
        c.execute("DELETE FROM tracked WHERE touched<?",(now-WINDOW,))
        c.execute("INSERT INTO tracked VALUES(?,?,?,?) ON CONFLICT(server) DO UPDATE SET country=excluded.country,touched=excluded.touched",(sid,country,now,now))
        c.execute("DELETE FROM tracked WHERE server IN (SELECT server FROM tracked ORDER BY touched DESC,server DESC LIMIT -1 OFFSET ?)",(MAX_TRACKED,))

def summary(sid,now=None):
    now=int(time.time() if now is None else now)
    with db() as c:
        rows=c.execute("SELECT at,sent,received,ping,jitter,score FROM samples WHERE server=? AND at>=? AND at<=? ORDER BY at",(sid,now-WINDOW,now)).fetchall()
        tracked=c.execute("SELECT next FROM tracked WHERE server=?",(sid,)).fetchone()
    def window(seconds):
        values=[r for r in rows if r[0]>=now-seconds]
        def avg(col):
            numbers=[r[col] for r in values if r[col] is not None]
            return round(mean(numbers),2) if numbers else None
        sent=sum(r[1] for r in values);received=sum(r[2] for r in values)
        return {"samples":len(values),"first":values[0][0] if values else None,"last":values[-1][0] if values else None,"ping":avg(3),"jitter":avg(4),"score":avg(5),"loss":round(100*(sent-received)/sent,2) if sent else None}
    return {"hour":window(3600),"day":window(WINDOW),"tracked":bool(tracked),"next":tracked[0] if tracked else None}

def run_due(servers,probe,lock):
    now=int(time.time())
    with db() as c:
        c.execute("DELETE FROM samples WHERE at<?",(now-WINDOW,))
        c.execute("DELETE FROM tracked WHERE touched<?",(now-WINDOW,))
        targets=c.execute("SELECT server,country FROM tracked WHERE next<=? ORDER BY next LIMIT 3",(now,)).fetchall()
    for sid,country in targets:
        if not lock.acquire(blocking=False):return
        try:
            row=next((x for x in servers(country) if x["id"]==sid),None)
            if row:probe(row,quick=True)
        except Exception:pass
        finally:
            lock.release()
            with db() as c:c.execute("UPDATE tracked SET next=? WHERE server=?",(int(time.time())+INTERVAL,sid))

def loop(*args):
    while True:
        try:run_due(*args)
        except Exception:pass
        time.sleep(20)

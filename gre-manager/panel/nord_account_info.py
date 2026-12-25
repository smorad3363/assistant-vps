"""Non-sensitive display metadata for the existing pilot account."""
from datetime import date, datetime
from zoneinfo import ZoneInfo
from pathlib import Path
import json
import threading
import time
from .store import atomic_json

BASE=Path("/var/lib/gremgr-nord")
LOCK=threading.RLock()

def read():
    path=BASE/"account-info.json"
    if not path.exists(): return {"name":"حساب ۱","expires":None,"last_test":None}
    return json.loads(path.read_text())

def public(configured):
    with LOCK:
        d=read() if configured else {"name":None,"expires":None,"last_test":None}
        expiry=d.get("expires")
        days=(date.fromisoformat(expiry)-datetime.now(ZoneInfo("Asia/Tehran")).date()).days if expiry else None
        return {"name":d.get("name"),"expires":expiry,"days":days,"last_test":d.get("last_test"),
                "official_limit":10,"persistent_connections":0}

def edit(payload):
    name=payload.get("name")
    if not isinstance(name,str) or not 1<=len(name.strip())<=60 or any(ord(c)<32 for c in name):
        raise ValueError("Invalid account name.")
    expiry=payload.get("expires") or None
    if expiry is not None:
        if not isinstance(expiry,str) or len(expiry)!=10: raise ValueError("Invalid expiry date.")
        try: expiry=date.fromisoformat(expiry).isoformat()
        except ValueError: raise ValueError("Invalid expiry date.") from None
    with LOCK:
        info=read()
        info.update(name=name.strip(),expires=expiry)
        atomic_json(BASE/"account-info.json",info)
    return public(True)

def record(result):
    with LOCK:
        info=read()
        info["last_test"]={"ok":bool(result.get("ok")),"at":int(time.time()),"server":result.get("server"),"elapsed_ms":result.get("elapsed_ms")}
        atomic_json(BASE/"account-info.json",info)

def reset():
    with LOCK:
        (BASE/"account-info.json").unlink(missing_ok=True)

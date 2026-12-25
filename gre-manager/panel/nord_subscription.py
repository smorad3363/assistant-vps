"""Read-only subscription verification using the official NordVPN services API."""
from datetime import datetime, timezone
import json
import time
import urllib.request
import urllib.error

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def parse_services(data,now=None):
    now=now or datetime.now(timezone.utc)
    if not isinstance(data,list) or any(not isinstance(x,dict) or not isinstance(x.get("service"),dict) or not isinstance(x["service"].get("id"),int) for x in data):
        raise ValueError("Unexpected services response")
    matches=[x for x in data if x["service"]["id"]==1]
    if not matches:return {"state":"no_subscription","expiry":None}
    dates=[]
    for row in matches:
        raw=row.get("expires_at")
        if not isinstance(raw,str):raise ValueError("Missing expiry")
        dt=datetime.fromisoformat(raw.replace("Z","+00:00"))
        if dt.tzinfo is None:dt=dt.replace(tzinfo=timezone.utc)
        dates.append(dt.astimezone(timezone.utc))
    expiry=max(dates)
    return {"state":"active" if expiry>now else "expired","expiry":expiry.isoformat()}

def check(token):
    started=time.monotonic()
    try:
        req=urllib.request.Request("https://api.nordvpn.com/v1/users/services",headers={"Accept":"application/json","Authorization":"Bearer token:"+token})
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=10) as response:
            raw=response.read(1024*1024+1)
        if len(raw)>1024*1024:raise ValueError("Oversize")
        result=parse_services(json.loads(raw))
    except urllib.error.HTTPError as e:
        result={"state":"token_invalid" if e.code==401 else "access_denied" if e.code==403 else "unavailable","expiry":None,"diagnostic":"http_error","http_status":int(e.code)}
    except urllib.error.URLError:
        result={"state":"unavailable","expiry":None,"diagnostic":"network_or_tls"}
    except TimeoutError:
        result={"state":"unavailable","expiry":None,"diagnostic":"timeout"}
    except (ValueError,TypeError):
        result={"state":"unavailable","expiry":None,"diagnostic":"invalid_response"}
    except Exception:
        result={"state":"unavailable","expiry":None,"diagnostic":"internal_error"}
    result.update(at=int(time.time()),elapsed_ms=round((time.monotonic()-started)*1000))
    return result

def verified_result(result):
    return isinstance(result,dict) and result.get("state") in ("active","expired","no_subscription")

def public(row):
    last=row.get("subscription_check")
    verified=last if verified_result(last) else row.get("subscription_verified") if last else None
    return {"configured":bool(row.get("access_token")),"last":last,"verified":verified,"next":row.get("subscription_next")}

def expiry_details(sub,manual_expiry,now):
    """Use only the official date for accounts with online verification."""
    if not sub.get("configured"):
        expiry=manual_expiry
        return {"expires":expiry,"days":(datetime.fromisoformat(expiry).date()-now.date()).days if expiry else None,
                "expiry_source":"manual" if expiry else None,"expiry_stale":False}
    last=sub.get("last") or {}
    verified=sub.get("verified") or {}
    raw=verified.get("expiry")
    if not verified_result(verified) or not raw:
        return {"expires":None,"days":None,"expiry_source":None,"expiry_stale":False}
    try:
        dt=datetime.fromisoformat(raw.replace("Z","+00:00"))
        if dt.tzinfo is None:dt=dt.replace(tzinfo=timezone.utc)
        day=dt.astimezone(now.tzinfo).date()
    except (ValueError,TypeError):
        return {"expires":None,"days":None,"expiry_source":None,"expiry_stale":False}
    stale=not verified_result(last) or now.timestamp()-verified.get("at",0)>7200
    return {"expires":day.isoformat(),"days":(day-now.date()).days,
            "expiry_source":"api","expiry_stale":stale}

def run_due(load,save,lock,checker=check):
    now=int(time.time())
    with lock:
        due=[(i,r["access_token"]) for i,r in load().items() if r.get("access_token") and r.get("subscription_next",0)<=now]
    for uid,token in due:
        result=checker(token)
        with lock:
            rows=load()
            row=rows.get(uid)
            if row is None or row.get("access_token")!=token:continue
            previous=row.get("subscription_check")
            if verified_result(result):
                row["subscription_verified"]=result
            elif verified_result(previous):
                row["subscription_verified"]=previous
            row["subscription_check"]=result
            row["subscription_next"]=int(time.time())+3600
            save(rows)

def loop(load,save,lock):
    while True:
        try:run_due(load,save,lock)
        except Exception:pass
        time.sleep(20)

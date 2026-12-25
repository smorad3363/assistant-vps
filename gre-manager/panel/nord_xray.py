"""Optional, bundled Xray runtime. No automatic installation or network changes."""
import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
import threading
import zipfile
from pathlib import Path

VERSION="26.12.22"
ASSETS={
 "x86_64":("Xray-linux-64.zip","70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"),
 "aarch64":("Xray-linux-arm64-v8a.zip","8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6"),
}
BUNDLE=Path(__file__).resolve().parents[1]/"vendor"/"xray"
RUNTIME=Path("/opt/gremgr/nord-runtime")
LOCK=threading.Lock()
FILES=("xray","geoip.dat","geosite.dat","LICENSE","README.md")

def asset():
    return ASSETS.get(platform.machine())

def installed():
    root=RUNTIME/"xray"
    try:
        return (root/"xray").is_file() and os.access(root/"xray",os.X_OK) and (root/"VERSION").read_text().strip()==VERSION
    except OSError:
        return False

def status():
    item=asset()
    return {"installed":installed(),"bundled":bool(item and (BUNDLE/item[0]).is_file()),
            "version":VERSION,"busy":LOCK.locked(),"supported":bool(item)}

def sha256(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def extract_verified(archive,digest,dest):
    if sha256(archive)!=digest:raise ValueError("Xray bundle checksum mismatch.")
    with zipfile.ZipFile(archive) as z:
        for name in FILES:
            if name not in z.namelist():raise ValueError("Incomplete Xray bundle.")
            info=z.getinfo(name)
            if info.is_dir() or info.file_size>128*1024*1024:raise ValueError("Invalid Xray bundle.")
            with z.open(info) as inp,(dest/name).open("wb") as out:
                shutil.copyfileobj(inp,out)
            (dest/name).chmod(0o755 if name=="xray" else 0o644)
    result=subprocess.run([str(dest/"xray"),"version"],cwd=dest,capture_output=True,text=True,timeout=5)
    if result.returncode or VERSION not in result.stdout.splitlines()[0]:
        raise ValueError("Xray version verification failed.")
    (dest/"VERSION").write_text(VERSION+"\n")
    (dest/"VERSION").chmod(0o644)

def install():
    if not LOCK.acquire(blocking=False):raise ValueError("Xray installation already running.")
    staging=None
    try:
        if installed():return status()
        item=asset()
        if not item or not (BUNDLE/item[0]).is_file():raise ValueError("Xray bundle unavailable.")
        RUNTIME.mkdir(mode=0o755,parents=True,exist_ok=True)
        if shutil.disk_usage(RUNTIME).free<160*1024*1024:raise ValueError("Insufficient disk space for Xray.")
        target=RUNTIME/"xray"
        if target.exists():raise ValueError("Existing Xray runtime requires review.")
        staging=Path(tempfile.mkdtemp(prefix=".xray-",dir=RUNTIME))
        extract_verified(BUNDLE/item[0],item[1],staging)
        staging.chmod(0o755)
        os.replace(staging,target)
        staging=None
        return status()
    finally:
        if staging:shutil.rmtree(staging,ignore_errors=True)
        LOCK.release()

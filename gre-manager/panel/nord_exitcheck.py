"""Small HTTPS reachability check; no account or routing management."""
import ipaddress
import socket

HOSTS=("api.ipify.org","checkip.amazonaws.com")

def resolve_targets(resolve=socket.getaddrinfo):
    targets=[]
    for host in HOSTS:
        try:
            rows=resolve(host,443,socket.AF_INET,socket.SOCK_STREAM)
            address=next((str(ipaddress.IPv4Address(r[4][0])) for r in rows if ipaddress.IPv4Address(r[4][0]).is_global),None)
            if address:targets.append((host,address))
        except (OSError,ValueError):
            continue
    return targets

def verify(targets,request,handshake):
    stamp=0
    for host,address in targets:
        try:
            response=request(host,address)
            stamp=handshake()
            if response.returncode==0 and stamp:
                addr=ipaddress.IPv4Address(response.stdout.strip())
                if addr.is_global:return str(addr),stamp,host
        except (ValueError,OSError):
            stamp=handshake()
        # A failed VPN handshake is not repaired by changing the HTTPS target.
        if not stamp:break
    return None,stamp,None

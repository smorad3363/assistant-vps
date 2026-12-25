"""Web-only overlay; original worker and network configuration stay untouched."""
from . import web
from .web import RPC
from pathlib import Path
import json

ROUTES={"nord.status","nord.credentials","nord.countries","nord.servers","nord.test","nord.clear","nord.probeCountries","nord.probeServers","nord.accountInfo","nord.export","nord.monitor","nord.policy","nord.subscriptionRetry","nord.xrayInstall","nord.linkCreate","nord.linkExport","nord.linkDelete","nord.qualityHistory"}
class Router(RPC):
    def request(self,route,payload,token=None,csrf=None,peer="local"):
        if route in ROUTES:
            return RPC("/run/gremgr-nord/control.sock").request(route,payload,token,csrf,peer)
        return super().request(route,payload,token,csrf,peer)

if __name__=="__main__":
    web.POST_ROUTES |= ROUTES
    config=Path("/run/gremgr/web.json")
    web.serve(json.loads(config.read_text()),Router(config.parent/"control.sock"))

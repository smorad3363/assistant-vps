"""Regression coverage for stalled TLS connections in the management listener."""
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from panel.web import serve


class TLSListenerTests(unittest.TestCase):
    def test_incomplete_handshake_does_not_block_https_and_is_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(cert), "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            ready = threading.Event()
            servers = []

            def on_ready(server):
                servers.append(server)
                ready.set()

            thread = threading.Thread(target=serve, args=(
                {"bind": "127.0.0.1", "port": 0, "tls": True,
                 "certificate": str(cert), "key": str(key)}, None, on_ready,
            ), daemon=True)
            thread.start()
            self.assertTrue(ready.wait(5))
            server = servers[0]
            address = server.server_address
            idle = []
            try:
                # The first client connects without sending a TLS ClientHello.
                idle.append(socket.create_connection(address, timeout=2))
                time.sleep(0.1)
                idle.extend(socket.create_connection(address, timeout=2) for _ in range(3))
                context = ssl.create_default_context(cafile=str(cert))
                url = f"https://127.0.0.1:{address[1]}/"
                with urllib.request.urlopen(url, context=context, timeout=2) as response:
                    self.assertEqual(response.status, 200)
                # The server must close stalled clients without client assistance.
                for client in idle:
                    client.settimeout(10)
                    self.assertEqual(client.recv(1), b"")
                with urllib.request.urlopen(url, context=context, timeout=2) as response:
                    self.assertEqual(response.status, 200)
            finally:
                for client in idle:
                    client.close()
                server.shutdown()
                thread.join(5)
                self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()

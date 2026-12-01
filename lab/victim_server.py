"""
Benign victim web server for the isolated demo lab.

Serves a small tenant-portal page so that traffic (normal browsing and,
separately, standard scanning tools) flows to this host and can be captured
and scored by the firewall dashboard in live mode.

    python lab/victim_server.py --host 10.10.1.1 --host 10.10.2.1 --port 8080
"""
import argparse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = ("<html><head><title>Tenant portal</title></head><body>"
        "<h1>Cloud tenant portal</h1><p>Service status: OK</p>"
        + "<p>Session data row.</p>" * 40 + "</body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    hosts = a.host or ["0.0.0.0"]
    servers = [ThreadingHTTPServer((h, a.port), Handler) for h in hosts]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("victim server on", ", ".join(f"{h}:{a.port}" for h in hosts), flush=True)
    servers[0].serve_forever()

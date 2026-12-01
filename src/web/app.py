"""
Dashboard backend for the Context-Aware Adaptive Firewall.

    python -m src.web.app                 # replay mode (default), http://127.0.0.1:5000
    python -m src.web.app --port 8000
    sudo python -m src.web.app --allow-live --iface veth-att --iface veth-cli

Endpoints (polled by the page):
    GET  /                      dashboard
    GET  /api/snapshot          stats, active rules, top hosts
    GET  /api/events?after=N    flow events newer than seq N
    GET  /api/status            feeder status
    POST /api/control           {action: pause|resume|restart|speed|mode, ...}
"""

import argparse
import os

from flask import Flask, jsonify, request, render_template

from src.live.runtime import FirewallRuntime
from src.live.replay import ReplayFeeder

app = Flask(__name__, template_folder="templates", static_folder="static")

STATE = {"runtime": None, "replay": None, "live": None, "mode": "replay",
         "allow_live": False, "ifaces": []}


def boot(allow_live=False, ifaces=(), apply_rules=False, fps=25.0,
         context_mode="display"):
    rt = FirewallRuntime(apply_rules=apply_rules, context_mode=context_mode)
    STATE["runtime"] = rt
    STATE["replay_context_mode"] = context_mode
    STATE["replay"] = ReplayFeeder(rt, fps=fps)
    STATE["allow_live"] = allow_live
    STATE["ifaces"] = list(ifaces)
    STATE["replay"].start()


@app.route("/")
def index():
    return render_template("index.html", allow_live=STATE["allow_live"])


@app.route("/api/snapshot")
def snapshot():
    return jsonify(STATE["runtime"].snapshot())


@app.route("/api/events")
def events():
    after = int(request.args.get("after", 0))
    return jsonify(STATE["runtime"].recent(after_seq=after, limit=80))


@app.route("/api/flows")
def flows():
    return jsonify(STATE["runtime"].flows_query(
        q=request.args.get("q", ""),
        action=request.args.get("action", ""),
        limit=int(request.args.get("limit", 200))))


@app.route("/api/hosts")
def hosts():
    return jsonify(STATE["runtime"].hosts_list(
        limit=int(request.args.get("limit", 50)),
        sort=request.args.get("sort", "reputation")))


@app.route("/api/host/<ip>")
def host(ip):
    detail = STATE["runtime"].host_detail(ip)
    if detail is None:
        return jsonify({"error": "unknown host"}), 404
    return jsonify(detail)


@app.route("/api/analytics")
def analytics():
    return jsonify(STATE["runtime"].analytics())


@app.route("/api/status")
def status():
    f = STATE["live"] if STATE["mode"] == "live" and STATE["live"] else STATE["replay"]
    s = f.status if f else {}
    s["active_mode"] = STATE["mode"]
    s["live_available"] = STATE["allow_live"]
    return jsonify(s)


@app.route("/api/control", methods=["POST"])
def control():
    data = request.get_json(force=True, silent=True) or {}
    action = data.get("action")
    replay = STATE["replay"]
    if action == "pause":
        replay.pause()
    elif action == "resume":
        replay.resume()
    elif action == "restart":
        replay.restart()
    elif action == "speed":
        replay.set_speed(data.get("fps", 25))
    elif action == "mode":
        return _switch_mode(data.get("mode", "replay"))
    else:
        return jsonify({"ok": False, "error": "unknown action"}), 400
    return jsonify({"ok": True})


def _switch_mode(mode):
    if mode == "live":
        if not STATE["allow_live"]:
            return jsonify({"ok": False, "error": "live mode not enabled on server"}), 400
        STATE["replay"].pause()
        STATE["runtime"].context_mode = "combine"   # live decisions fuse context
        if STATE["live"] is None:
            from src.live.capture import LiveFeeder
            STATE["live"] = LiveFeeder(STATE["runtime"], STATE["ifaces"])
            STATE["live"].start()
        else:
            STATE["live"].resume()
        STATE["mode"] = "live"
    else:
        if STATE["live"]:
            STATE["live"].pause()
        STATE["runtime"].context_mode = STATE.get("replay_context_mode", "display")
        STATE["replay"].resume()
        STATE["mode"] = "replay"
    return jsonify({"ok": True, "mode": STATE["mode"]})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--fps", type=float, default=25.0)
    ap.add_argument("--allow-live", action="store_true",
                    help="enable the live-capture toggle (needs root + scapy)")
    ap.add_argument("--iface", action="append", default=[],
                    help="interface(s) to sniff in live mode (repeatable)")
    ap.add_argument("--apply-rules", action="store_true",
                    help="actually push nftables rules (needs root)")
    ap.add_argument("--context", choices=["display", "combine", "off"],
                    default="display",
                    help="replay context layer: display (default, keeps validated "
                         "numbers), combine (fuse context into decisions), off")
    a = ap.parse_args()
    boot(allow_live=a.allow_live, ifaces=a.iface or ["veth-att", "veth-cli"],
         apply_rules=a.apply_rules, fps=a.fps, context_mode=a.context)
    print(f"[*] Firewall dashboard on http://{a.host}:{a.port}  (mode=replay)")
    app.run(host=a.host, port=a.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()

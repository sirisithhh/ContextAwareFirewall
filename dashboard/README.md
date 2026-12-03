# Web dashboard

The site and operations console for the Context-Aware Adaptive Firewall: Home, Live demo, Results and Method. It's a React + TypeScript + Vite + Tailwind app with Recharts charts. The production build is written to `../src/web/dist`, which is committed, and Flask serves it at `/`.

The shell and Home page were first generated with Lovable. They were then ported to a plain Vite SPA so Flask can serve them, and the Live demo, Results and Method pages were added.

## Running it

**With the real engine (normal use).** You don't need Node for this, because the build is already committed:

```bash
python -m src.web.app --host 0.0.0.0 --port 8501
# open http://localhost:8501         -> new dashboard
#      http://localhost:8501/classic -> previous single-page console
```

The Live demo checks `/api/status` when it loads. If the API answers, every number comes from `src/live/runtime.py` through the existing JSON API, which hasn't changed. The page polls these endpoints:

| Endpoint | Interval |
|---|---|
| `/api/events?after=N` | 350 ms |
| `/api/snapshot` | 900 ms |
| `/api/status` | 1.3 s |
| `/api/analytics` | 1.4 s |
| `/api/flows`, `/api/hosts`, `/api/host/<ip>` | only while that view is open |

Pause, restart and speed changes are sent as `POST /api/control`.

**Offline / static hosting.** If no API answers, the demo replays the real exported engine output in `src/data/demo-data.json` and recomputes the counts, metrics, timeline, rule countdowns and analytics in the browser. The API / Offline switch in the control bar toggles between the two sources.

## Developing

```bash
cd dashboard
npm install
npm run dev        # http://localhost:5173, proxies /api to http://127.0.0.1:8501 (override with VITE_API_PROXY)
npm run build      # type-check + build into ../src/web/dist (commit the result)
```

`VITE_API_BASE` points the built app at an API on another origin. It defaults to same-origin.

## Data

`src/data/demo-data.json` is real output. It was made by replaying the first 22,000 held-out CSE-CIC-IDS2018 test flows through `FirewallRuntime` and adding the offline results from `results/`. `DATA_GUIDE.md` documents the schema. To regenerate it, run this from the repo root (needs pandas):

```bash
python dashboard/export_demo_data.py dashboard/src/data 22000
```

## Layout

```
src/
  pages/         Home, Demo, Results, Method
  demo/          api.ts (Flask client) · replay.ts (offline engine) · useFirewall.ts (one hook, both sources)
  components/
    site/        nav, footer, cards, badges, theme toggle
    home/        hero feed, comparison chart, pipeline, response ladder, context grid
    demo/        control bar, KPIs, feed, decision path, flow drawer, flows/hosts/rules/analytics tabs
  lib/tokens.ts  every action / chart colour (CSS variables, theme-aware)
  types/         strict types for the API and demo-data.json
```

Keyboard shortcuts in the demo: `Space` pauses or resumes, `1`–`5` switch views, `/` jumps to flow search, and `Esc` closes the drawer.

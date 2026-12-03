import type { Analytics, Control, FlowEvent, HostDetail, HostList, Snapshot, Status } from "@/types/firewall";

// Same-origin by default (Flask serves this app). Override with VITE_API_BASE for a remote backend.
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

async function get<T>(path: string, timeoutMs = 4000): Promise<T> {
  const ctrl = new AbortController();
  const id = window.setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${BASE}${path}`, { signal: ctrl.signal, headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`${res.status} ${path}`);
    const type = res.headers.get("content-type") ?? "";
    if (!type.includes("json")) throw new Error(`non-JSON response for ${path}`);
    return (await res.json()) as T;
  } finally {
    window.clearTimeout(id);
  }
}

export const api = {
  status: () => get<Status>("/api/status", 1500),
  snapshot: () => get<Snapshot>("/api/snapshot"),
  events: (after: number) => get<FlowEvent[]>(`/api/events?after=${after}`),
  analytics: () => get<Analytics>("/api/analytics"),
  flows: (q: string, action: string, limit = 200) =>
    get<FlowEvent[]>(`/api/flows?q=${encodeURIComponent(q)}&action=${encodeURIComponent(action)}&limit=${limit}`),
  hosts: (sort: string, limit = 60) => get<HostList>(`/api/hosts?sort=${encodeURIComponent(sort)}&limit=${limit}`),
  host: async (ip: string): Promise<HostDetail | null> => {
    try {
      return await get<HostDetail>(`/api/host/${encodeURIComponent(ip)}`);
    } catch {
      return null;
    }
  },
  control: async (body: Control) => {
    const res = await fetch(`${BASE}/api/control`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.ok;
  },
};

/** True when the Flask runtime answers /api/status with a replay/live status payload. */
export async function probeLive(): Promise<boolean> {
  try {
    const s = await api.status();
    return typeof s.total === "number" && typeof s.position === "number";
  } catch {
    return false;
  }
}

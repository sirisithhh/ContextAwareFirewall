import { Clock, Fingerprint, Globe, Network, PlugZap, Repeat, TrendingUp, XCircle, type LucideIcon } from "lucide-react";

export const CONTEXT_DIMS: { icon: LucideIcon; name: string; signal: string; key: string }[] = [
  { icon: Globe, name: "Geographic anomaly", key: "geographic_anomaly", signal: "GeoIP via MaxMind GeoLite2 if present, otherwise a tenant / internal / external classification." },
  { icon: Fingerprint, name: "Device trust", key: "device_trust", signal: "Known tenant host vs. unknown source, and fingerprint changes." },
  { icon: Clock, name: "Temporal anomaly", key: "temporal_anomaly", signal: "Activity outside the host's usual hours." },
  { icon: TrendingUp, name: "Behavioural score", key: "behavioral_score", signal: "Connection volume vs. the host's baseline." },
  { icon: Repeat, name: "Connection frequency", key: "connection_frequency", signal: "Short-term connection rate." },
  { icon: XCircle, name: "Failed-connection rate", key: "failed_connection_rate", signal: "Share of reset or failed connections." },
  { icon: Network, name: "Protocol deviation", key: "protocol_deviation", signal: "A source using a protocol it hasn't used before." },
  { icon: PlugZap, name: "Service deviation", key: "service_deviation", signal: "A source touching many destination ports." },
];

export function ContextGrid() {
  return (
    <ul className="grid gap-px overflow-hidden rounded-[10px] border border-border bg-border sm:grid-cols-2 lg:grid-cols-4">
      {CONTEXT_DIMS.map((d) => (
        <li key={d.key} className="flex flex-col gap-3 bg-surface-1 p-4">
          <d.icon className="size-4 text-brand" aria-hidden />
          <div>
            <h3 className="text-sm font-semibold text-foreground">{d.name}</h3>
            <p className="num mt-0.5 text-[11px] text-faint">{d.key}</p>
            <p className="mt-2 text-xs leading-relaxed text-muted-foreground">{d.signal}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

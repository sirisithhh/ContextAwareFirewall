import { SITE } from "@/config/site";
import { LogoMark } from "./Logo";

export function SiteFooter() {
  return (
    <footer className="border-t border-border bg-surface-1">
      <div className="mx-auto grid max-w-6xl gap-8 px-4 py-10 sm:px-6 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <div className="flex items-start gap-3">
          <LogoMark className="size-7 shrink-0" />
          <div className="min-w-0">
            <p className="text-sm font-semibold text-foreground">{SITE.name}</p>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
              Built as a research project on context-aware, adaptive network security for cloud computing.
            </p>
            <a href={SITE.githubUrl} target="_blank" rel="noreferrer" className="num mt-3 inline-block break-all text-xs text-brand hover:underline">
              {SITE.githubUrl.replace("https://", "")}
            </a>
          </div>
        </div>
        <div>
          <p className="num mb-3 text-[11px] uppercase tracking-[0.14em] text-faint">Datasets &amp; acknowledgements</p>
          <ul className="space-y-2.5 text-xs leading-relaxed text-muted-foreground">
            <li>
              <span className="font-medium text-foreground">CSE-CIC-IDS2018:</span> I. Sharafaldin, A. H. Lashkari, A. A.
              Ghorbani, <em>“Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”</em>,
              ICISSP 2018. Communications Security Establishment &amp; Canadian Institute for Cybersecurity.
            </li>
            <li>
              <span className="font-medium text-foreground">NSL-KDD:</span> M. Tavallaee, E. Bagheri, W. Lu, A. A. Ghorbani,{" "}
              <em>“A Detailed Analysis of the KDD CUP 99 Data Set”</em>, IEEE CISDA 2009.
            </li>
            <li>GeoIP lookups use MaxMind GeoLite2 data when it is available.</li>
          </ul>
        </div>
      </div>
    </footer>
  );
}

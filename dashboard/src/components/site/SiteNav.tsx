import { Link, NavLink } from "react-router-dom";
import { Menu, X } from "lucide-react";
import { useState } from "react";
import { SITE } from "@/config/site";
import { cn } from "@/lib/utils";
import { LogoMark } from "./Logo";
import { ThemeToggle } from "./ThemeToggle";
import { GithubIcon } from "./GithubIcon";

const LINKS = [
  { to: "/", label: "Home" },
  { to: "/demo", label: "Live demo" },
  { to: "/results", label: "Results" },
  { to: "/method", label: "Method" },
] as const;

const linkCls = "rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-surface-3 hover:text-foreground";
const activeCls = "text-foreground bg-surface-3";

export function SiteNav() {
  const [open, setOpen] = useState(false);
  return (
    <header className="sticky top-0 z-40 border-b border-border bg-background/95 backdrop-blur-none">
      <nav aria-label="Main" className="mx-auto flex h-14 max-w-6xl items-center gap-4 px-4 sm:px-6">
        <Link to="/" className="flex min-w-0 items-center gap-2.5" onClick={() => setOpen(false)}>
          <LogoMark className="size-7 shrink-0" />
          <span className="truncate text-sm font-semibold tracking-tight text-foreground">{SITE.name}</span>
        </Link>
        <div className="ml-auto hidden items-center gap-1 md:flex">
          {LINKS.map((l) => (
            <NavLink key={l.to} to={l.to} end className={({ isActive }) => cn(linkCls, isActive && activeCls)}>
              {l.label}
            </NavLink>
          ))}
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2 md:ml-2">
          <a
            href={SITE.githubUrl}
            target="_blank"
            rel="noreferrer"
            className="hidden h-8 items-center gap-2 rounded-md border border-border px-3 text-sm text-foreground transition-colors hover:bg-surface-3 sm:inline-flex"
          >
            <GithubIcon /> GitHub
          </a>
          <ThemeToggle />
          <button
            type="button"
            className="inline-flex size-8 items-center justify-center rounded-md border border-border text-muted-foreground md:hidden"
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            aria-controls="mobile-menu"
            onClick={() => setOpen((o) => !o)}
          >
            {open ? <X className="size-4" /> : <Menu className="size-4" />}
          </button>
        </div>
      </nav>
      {open && (
        <div id="mobile-menu" className="border-t border-border bg-background px-4 py-3 md:hidden">
          <div className="flex flex-col gap-1">
            {LINKS.map((l) => (
              <NavLink key={l.to} to={l.to} end onClick={() => setOpen(false)} className={({ isActive }) => cn(linkCls, isActive && activeCls)}>
                {l.label}
              </NavLink>
            ))}
            <a href={SITE.githubUrl} target="_blank" rel="noreferrer" className={`${linkCls} inline-flex items-center gap-2`}>
              <GithubIcon /> GitHub
            </a>
          </div>
        </div>
      )}
    </header>
  );
}

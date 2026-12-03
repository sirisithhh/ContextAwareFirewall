export function LogoMark({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="7" className="fill-surface-3" />
      <path d="M16 5.5 7.5 8.6v6.6c0 5.4 3.6 9.6 8.5 11.3 4.9-1.7 8.5-5.9 8.5-11.3V8.6Z" fill="none" className="stroke-brand" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="M12 16.2h8M14 12.6h4M14 19.8h4" className="stroke-foreground" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

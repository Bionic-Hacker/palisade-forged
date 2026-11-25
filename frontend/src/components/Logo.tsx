/**
 * The Palisade Forged mark: five pointed stakes, the centre one tallest, inside a shield whose base
 * is one forged bar. Straight lines and 45-degree cuts only, so it stays crisp at 16 px. Drawn in
 * currentColor so it takes the theme's accent; public/favicon.svg is the same shape.
 */
export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} role="img" aria-label="Palisade Forged">
      <path
        d="M16 1.5 29 6v10.5c0 7-5.4 11.9-13 14-7.6-2.1-13-7-13-14V6Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <g fill="currentColor">
        <path d="M8 13.5 9.5 12 11 13.5V22H8Z" />
        <path d="M11.75 11 13.25 9.5 14.75 11V22h-3Z" />
        <path d="M14.5 9.5 16 7.5l1.5 2V22h-3Z" />
        <path d="M17.25 11 18.75 9.5 20.25 11V22h-3Z" />
        <path d="M21 13.5 22.5 12 24 13.5V22h-3Z" />
        <rect x="7" y="23" width="18" height="2.5" rx="0.5" />
      </g>
    </svg>
  );
}

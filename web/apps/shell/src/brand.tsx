/**
 * HardlineOS brand assets. The SVG sources live in /brand at the repo root and
 * are served from /brand/ (web/apps/shell/public/brand).
 */

/** The hexagon "H" mark without a background, for dark glass surfaces. */
export function BrandMark({ size = 24, label }: { size?: number; label?: string }) {
  return (
    <img
      className="brand-mark"
      src={size < 28 ? "/brand/hardlineos-mark-small.svg" : "/brand/hardlineos-mark.svg"}
      width={size}
      height={size}
      alt={label ?? ""}
      aria-hidden={label ? undefined : true}
      draggable={false}
    />
  );
}

/** The app icon (mark on its rounded tile), for hero spots. */
export function BrandIcon({ size = 64 }: { size?: number }) {
  return <img className="brand-icon" src="/brand/hardlineos-icon.svg" width={size} height={size} alt="" aria-hidden draggable={false} />;
}

/** The wordmark's outlined SVG is 688.4 x 76 (cap height plus a little room). */
const WORDMARK_RATIO = 688.4 / 76;

/** "HARDLINEOS" in the logo's lettering: white HARDLINE, gradient OS. */
export function Wordmark({ className = "", height = 13 }: { className?: string; height?: number }) {
  return (
    <img
      className={`wordmark ${className}`}
      src="/brand/hardlineos-wordmark.svg"
      width={Math.round(height * WORDMARK_RATIO)}
      height={height}
      alt="HardlineOS"
      draggable={false}
    />
  );
}

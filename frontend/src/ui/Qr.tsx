// A QR code drawn as SVG rectangles: no inline HTML, no data: image, no third-party service, so
// the enrollment secret never leaves the page and the strict CSP is untouched.

import qrcode from "qrcode-generator";
import { useMemo } from "react";

export function Qr({ value, label, size = 196 }: { value: string; label: string; size?: number }) {
  const { count, path } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    const n = qr.getModuleCount();
    let d = "";
    for (let row = 0; row < n; row++) {
      for (let col = 0; col < n; col++) {
        if (qr.isDark(row, col)) d += `M${col + 4} ${row + 4}h1v1h-1z`;
      }
    }
    return { count: n, path: d };
  }, [value]);
  const box = count + 8; // a four-module quiet zone, as scanners expect
  return (
    <svg role="img" aria-label={label} width={size} height={size} viewBox={`0 0 ${box} ${box}`} shapeRendering="crispEdges">
      {/* Fixed colours in both themes, on purpose: authenticator apps read dark modules on a
          light ground most reliably. */}
      <rect width={box} height={box} fill="#ECEEF2" />
      <path d={path} fill="#0A0C10" />
    </svg>
  );
}

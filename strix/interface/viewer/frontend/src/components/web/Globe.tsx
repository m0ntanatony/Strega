import { useEffect, useRef, useState } from "react";
import { landPoints } from "@/lib/landMask";

export interface GlobeMarker {
  id: string;
  lat: number;
  lon: number;
  /** Shown when the marker is hovered. */
  label: string;
  sub?: string;
  severity?: string;
  /** Draws a slow pulse around the dot — used for the newest entries. */
  hot?: boolean;
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#eab308",
  low: "#38bdf8",
};

/**
 * A turning dot-matrix Earth with the feed's vulnerabilities on it.
 *
 * **What a dot means.** The feeds carry no location — CISA does not say where
 * anything is being exploited and NVD does not say where anyone is — so a dot
 * is placed by the one geographic fact that is actually known: where the
 * vendor is headquartered. A dot over Prague is JetBrains having a CVE, not
 * something happening in Prague. Vendors with no known headquarters get no
 * dot rather than an invented one, and the panel says how many that leaves out.
 *
 * Land is a 2 KB mask baked into the bundle, so this draws with no map data
 * and makes no request.
 */
export function Globe({
  className,
  markers = [],
  onSelect,
}: {
  className?: string;
  markers?: GlobeMarker[];
  onSelect?: (marker: GlobeMarker) => void;
}) {
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const [hover, setHover] = useState<{ marker: GlobeMarker; x: number; y: number } | null>(null);
  // Read inside the animation loop, so new markers do not restart it.
  const markerRef = useRef(markers);
  const pointer = useRef<{ x: number; y: number } | null>(null);
  const spin = useRef(true);

  markerRef.current = markers;

  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const ctx = el.getContext("2d");
    if (!ctx) return;

    const land = landPoints().map(({ lon, lat }) => unit(lat, lon));
    const still = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    let frame = 0;
    let angle = -0.4;
    let last = performance.now();
    let shown: { marker: GlobeMarker; x: number; y: number } | null = null;

    const draw = (now: number) => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const width = el.clientWidth;
      const height = el.clientHeight;
      if (el.width !== width * dpr || el.height !== height * dpr) {
        el.width = width * dpr;
        el.height = height * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      if (width === 0 || height === 0) {
        frame = requestAnimationFrame(draw);
        return;
      }

      const radius = Math.min(width * 0.62, height * 1.15);
      const cx = width / 2;
      const cy = height + radius * 0.3;

      angle += ((now - last) / 1000) * (!still && spin.current ? 0.12 : 0);
      last = now;
      const sin = Math.sin(angle);
      const cos = Math.cos(angle);
      const tilt = 0.36;
      const sinT = Math.sin(tilt);
      const cosT = Math.cos(tilt);

      const project = (p: { x: number; y: number; z: number }) => {
        const x = p.x * cos + p.z * sin;
        const zr = p.z * cos - p.x * sin;
        const y = p.y * cosT - zr * sinT;
        const z = zr * cosT + p.y * sinT;
        return { px: cx + x * radius, py: cy - y * radius, z };
      };

      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(255,255,255,0.016)";
      ctx.fill();

      for (const point of land) {
        const { px, py, z } = project(point);
        if (z <= 0.02 || py > height + 2) continue;
        const depth = Math.sqrt(z);
        ctx.globalAlpha = 0.14 + depth * 0.5;
        ctx.fillStyle = "#38bdf8";
        ctx.beginPath();
        ctx.arc(px, py, Math.max(0.7, radius * 0.005 * (0.45 + depth)), 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // Markers last, so they sit above the land.
      const hits: { marker: GlobeMarker; x: number; y: number; r: number }[] = [];
      const pulse = (Math.sin(now / 520) + 1) / 2;
      for (const marker of markerRef.current) {
        const { px, py, z } = project(unit(marker.lat, marker.lon));
        if (z <= 0.04 || py > height + 6) continue;
        const colour = SEVERITY_COLOR[marker.severity ?? ""] ?? "#f87171";
        const depth = Math.sqrt(z);
        const size = Math.max(1.8, radius * 0.013 * (0.5 + depth));
        if (marker.hot) {
          ctx.globalAlpha = 0.1 + 0.18 * pulse * depth;
          ctx.fillStyle = colour;
          ctx.beginPath();
          ctx.arc(px, py, size * (2.4 + pulse * 1.6), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 0.35 + depth * 0.6;
        ctx.fillStyle = colour;
        ctx.beginPath();
        ctx.arc(px, py, size, 0, Math.PI * 2);
        ctx.fill();
        hits.push({ marker, x: px, y: py, r: Math.max(9, size * 2.2) });
      }
      ctx.globalAlpha = 1;

      // Hit-test against this frame's positions, so the tooltip tracks a
      // marker as the globe turns instead of going stale.
      const at = pointer.current;
      let best: (typeof hits)[number] | null = null;
      if (at) {
        let nearest = Infinity;
        for (const hit of hits) {
          const d = Math.hypot(hit.x - at.x, hit.y - at.y);
          if (d < hit.r && d < nearest) {
            best = hit;
            nearest = d;
          }
        }
      }
      // Hovering holds the globe still, so a dot can actually be clicked.
      spin.current = best === null;
      const next = best ? { marker: best.marker, x: best.x, y: best.y } : null;
      if (next?.marker.id !== shown?.marker.id || (next && shown && next.x !== shown.x)) {
        shown = next;
        setHover(next);
      }

      frame = requestAnimationFrame(draw);
    };

    frame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(frame);
  }, []);

  const track = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    pointer.current = { x: e.clientX - box.left, y: e.clientY - box.top };
  };

  return (
    <div className={className}>
      <canvas
        ref={canvas}
        className="h-full w-full"
        onPointerMove={track}
        onPointerLeave={() => {
          pointer.current = null;
        }}
        onClick={() => hover && onSelect?.(hover.marker)}
        style={{ cursor: hover ? "pointer" : "default" }}
      />
      {hover && (
        <div
          className="pointer-events-none absolute z-10 max-w-[230px] -translate-x-1/2 -translate-y-full rounded-lg border border-[#2a2a2a] bg-[#0c0c0c] px-2.5 py-1.5 shadow-lg"
          style={{ left: hover.x, top: hover.y - 10 }}
        >
          <p className="font-mono text-[11px] text-white">{hover.marker.label}</p>
          {hover.marker.sub && (
            <p className="mt-0.5 text-[10px] leading-snug text-[#999]">{hover.marker.sub}</p>
          )}
        </div>
      )}
    </div>
  );
}

function unit(lat: number, lon: number) {
  const phi = (lat * Math.PI) / 180;
  const lambda = (lon * Math.PI) / 180;
  const cosPhi = Math.cos(phi);
  return { x: cosPhi * Math.sin(lambda), y: Math.sin(phi), z: cosPhi * Math.cos(lambda) };
}

export default Globe;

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

/** Auto-spin, radians per second. */
const SPIN = 0.12;
/** Pixels a press may move and still count as a click, not a drag. */
const CLICK_SLOP = 5;
/** How quickly a flick dies away, per second (0-1: fraction kept). */
const FRICTION = 0.06;
const MAX_PITCH = 1.2;

/**
 * A dot-matrix Earth with the feed's vulnerabilities on it. Drag to turn it
 * (it keeps turning after a flick, then settles back into its slow spin);
 * hover a dot for what it is; click it to open it.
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
  framing = "horizon",
}: {
  className?: string;
  markers?: GlobeMarker[];
  onSelect?: (marker: GlobeMarker) => void;
  /** "horizon": a big Earth rising from the bottom edge. "full": the whole sphere. */
  framing?: "horizon" | "full";
}) {
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const [hover, setHover] = useState<{ marker: GlobeMarker; x: number; y: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  // Read inside the animation loop, so new props do not restart it.
  const markerRef = useRef(markers);
  const framingRef = useRef(framing);
  const pointer = useRef<{ x: number; y: number } | null>(null);
  // Orientation and motion, shared by the pointer handlers and the loop.
  const view = useRef({
    yaw: -0.4,
    pitch: 0.36,
    vYaw: 0,
    vPitch: 0,
    drag: null as null | { x: number; y: number; moved: number; t: number; id: number },
    radius: 1,
    hovering: false,
    // When each marker first appeared, for its drop-in.
    born: new Map<string, number>(),
  });

  markerRef.current = markers;
  framingRef.current = framing;

  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const ctx = el.getContext("2d");
    if (!ctx) return;

    const land = landPoints().map(({ lon, lat }) => unit(lat, lon));
    const still = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    const v = view.current;
    let frame = 0;
    let last = performance.now();
    let shown: { marker: GlobeMarker; x: number; y: number } | null = null;

    const draw = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const width = el.clientWidth;
      const height = el.clientHeight;
      if (el.width !== Math.round(width * dpr) || el.height !== Math.round(height * dpr)) {
        el.width = Math.round(width * dpr);
        el.height = Math.round(height * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      if (width === 0 || height === 0) {
        frame = requestAnimationFrame(draw);
        return;
      }

      const full = framingRef.current === "full";
      const radius = full
        ? Math.min(width, height) * 0.42
        : Math.min(width * 0.62, height * 1.15);
      const cx = width / 2;
      const cy = full ? height / 2 : height + radius * 0.3;
      v.radius = radius;

      // Motion: a drag sets the angles directly; after release the flick's
      // velocity decays into the steady auto-spin.
      if (!v.drag) {
        const keep = Math.pow(FRICTION, dt);
        const target = still || v.hovering ? 0 : SPIN;
        v.vYaw = target + (v.vYaw - target) * keep;
        v.vPitch *= keep;
        v.yaw += v.vYaw * dt;
        v.pitch += v.vPitch * dt;
        // Ease the tilt back towards a pleasant default when left alone.
        if (Math.abs(v.vPitch) < 0.02) v.pitch += (0.36 - v.pitch) * Math.min(1, dt * 0.4);
      }
      v.pitch = Math.max(-MAX_PITCH, Math.min(MAX_PITCH, v.pitch));

      const sin = Math.sin(v.yaw);
      const cos = Math.cos(v.yaw);
      const sinT = Math.sin(v.pitch);
      const cosT = Math.cos(v.pitch);

      const project = (p: { x: number; y: number; z: number }) => {
        const x = p.x * cos + p.z * sin;
        const zr = p.z * cos - p.x * sin;
        const y = p.y * cosT - zr * sinT;
        const z = zr * cosT + p.y * sinT;
        return { px: cx + x * radius, py: cy - y * radius, z };
      };

      // Atmosphere: a soft rim of light just outside the sphere.
      const glow = ctx.createRadialGradient(cx, cy, radius * 0.92, cx, cy, radius * 1.18);
      glow.addColorStop(0, "rgba(56,189,248,0.10)");
      glow.addColorStop(1, "rgba(56,189,248,0)");
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.18, 0, Math.PI * 2);
      ctx.fill();

      const body = ctx.createRadialGradient(
        cx - radius * 0.35, cy - radius * 0.4, radius * 0.1, cx, cy, radius
      );
      body.addColorStop(0, "rgba(255,255,255,0.045)");
      body.addColorStop(1, "rgba(255,255,255,0.01)");
      ctx.fillStyle = body;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#38bdf8";
      for (const point of land) {
        const { px, py, z } = project(point);
        if (z <= 0.02 || py > height + 2) continue;
        const depth = Math.sqrt(z);
        ctx.globalAlpha = 0.14 + depth * 0.5;
        ctx.beginPath();
        ctx.arc(px, py, Math.max(0.7, radius * 0.005 * (0.45 + depth)), 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // Markers last, so they sit above the land.
      const hits: { marker: GlobeMarker; x: number; y: number; r: number }[] = [];
      const pulse = (Math.sin(now / 520) + 1) / 2;
      const live = new Set<string>();
      markerRef.current.forEach((marker, index) => {
        live.add(marker.id);
        if (!v.born.has(marker.id)) v.born.set(marker.id, now + index * 45);
        // Drop in: each dot falls from above the surface and settles, one
        // after another, the first time it appears.
        const age = still ? 1 : Math.max(0, Math.min(1, (now - v.born.get(marker.id)!) / 650));
        if (age <= 0) return;
        const ease = 1 - Math.pow(1 - age, 3);
        const lift = 1 + (1 - ease) * 0.35;
        const base = unit(marker.lat, marker.lon);
        const { px, py, z } = project({ x: base.x * lift, y: base.y * lift, z: base.z * lift });
        if (z <= 0.04 || py > height + 6) return;
        const colour = SEVERITY_COLOR[marker.severity ?? ""] ?? "#f87171";
        const depth = Math.sqrt(Math.min(1, z));
        const size = Math.max(1.8, radius * 0.013 * (0.5 + depth));
        // A short stalk while it lands, so the drop reads as motion.
        if (ease < 1) {
          const ground = project(base);
          ctx.globalAlpha = 0.5 * (1 - ease);
          ctx.strokeStyle = colour;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(ground.px, ground.py);
          ctx.lineTo(px, py);
          ctx.stroke();
        }
        if (marker.hot) {
          ctx.globalAlpha = (0.1 + 0.18 * pulse * depth) * ease;
          ctx.fillStyle = colour;
          ctx.beginPath();
          ctx.arc(px, py, size * (2.4 + pulse * 1.6), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = (0.35 + depth * 0.6) * ease;
        ctx.fillStyle = colour;
        ctx.beginPath();
        ctx.arc(px, py, size, 0, Math.PI * 2);
        ctx.fill();
        hits.push({ marker, x: px, y: py, r: Math.max(9, size * 2.2) });
      });
      ctx.globalAlpha = 1;
      for (const id of v.born.keys()) if (!live.has(id)) v.born.delete(id);

      // Hit-test against this frame's positions, so the tooltip tracks a
      // marker as the globe turns instead of going stale.
      const at = v.drag ? null : pointer.current;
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
      // Hovering a dot eases the spin to a stop, so it can actually be clicked.
      v.hovering = best !== null;
      const next = best ? { marker: best.marker, x: best.x, y: best.y } : null;
      if (
        next?.marker.id !== shown?.marker.id ||
        (next && shown && (Math.abs(next.x - shown.x) > 0.5 || Math.abs(next.y - shown.y) > 0.5))
      ) {
        shown = next;
        setHover(next);
      }

      frame = requestAnimationFrame(draw);
    };

    frame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(frame);
  }, []);

  const local = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    return { x: e.clientX - box.left, y: e.clientY - box.top };
  };

  const down = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0) return;
    const v = view.current;
    const p = local(e);
    v.drag = { ...p, moved: 0, t: performance.now(), id: e.pointerId };
    v.vYaw = 0;
    v.vPitch = 0;
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const move = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const p = local(e);
    pointer.current = p;
    const v = view.current;
    const drag = v.drag;
    if (!drag || drag.id !== e.pointerId) return;
    const dx = p.x - drag.x;
    const dy = p.y - drag.y;
    drag.moved += Math.hypot(dx, dy);
    if (drag.moved > CLICK_SLOP && !dragging) setDragging(true);
    // One radius of drag turns the globe by about one radian, so the surface
    // under the pointer stays roughly under it.
    const k = 1 / Math.max(80, v.radius);
    const now = performance.now();
    const dt = Math.max(0.008, (now - drag.t) / 1000);
    v.yaw += dx * k;
    v.pitch += dy * k;
    // Velocity for the flick, smoothed so a jittery last event does not decide it.
    v.vYaw = 0.6 * v.vYaw + 0.4 * ((dx * k) / dt);
    v.vPitch = 0.6 * v.vPitch + 0.4 * ((dy * k) / dt);
    drag.x = p.x;
    drag.y = p.y;
    drag.t = now;
  };

  const up = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const v = view.current;
    const drag = v.drag;
    if (!drag || drag.id !== e.pointerId) return;
    v.drag = null;
    setDragging(false);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    // Held still before letting go: no flick.
    if (performance.now() - drag.t > 120) {
      v.vYaw = 0;
      v.vPitch = 0;
    }
    if (drag.moved <= CLICK_SLOP && hover) onSelect?.(hover.marker);
  };

  return (
    <div className={className}>
      <canvas
        ref={canvas}
        className="h-full w-full select-none"
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={up}
        onPointerLeave={() => {
          if (!view.current.drag) pointer.current = null;
        }}
        style={{
          cursor: dragging ? "grabbing" : hover ? "pointer" : "grab",
          // The page must not scroll or zoom while a finger turns the globe.
          touchAction: "none",
        }}
        role="img"
        aria-label={`Globe with ${markers.length} vulnerabilities placed at their vendors' headquarters. Drag to turn it.`}
      />
      {hover && !dragging && (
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

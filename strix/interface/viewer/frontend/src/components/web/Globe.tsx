import { useEffect, useRef } from "react";
import { landPoints } from "@/lib/landMask";

/**
 * A slowly turning dot-matrix Earth, drawn on a canvas.
 *
 * It is scenery for the exploit feed's counters, and deliberately carries no
 * data: nothing here is positioned by where anything happened, because the
 * feeds say nothing about that and a globe that implied otherwise would be
 * inventing it. Land comes from a 2 KB mask baked into the bundle, so this
 * draws with no map data and no network.
 */
export function Globe({ className }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Pre-compute each land cell on the unit sphere; only the rotation changes.
    const points = landPoints().map(({ lon, lat }) => {
      const phi = (lat * Math.PI) / 180;
      const lambda = (lon * Math.PI) / 180;
      const cosPhi = Math.cos(phi);
      return { x: cosPhi * Math.sin(lambda), y: Math.sin(phi), z: cosPhi * Math.cos(lambda) };
    });

    const still = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    let frame = 0;
    let angle = -0.4;
    let last = performance.now();

    const draw = (now: number) => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const width = canvas.clientWidth;
      const height = canvas.clientHeight;
      if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      if (width === 0 || height === 0) {
        frame = requestAnimationFrame(draw);
        return;
      }

      // Centred horizontally, pushed down so only the top of the globe shows.
      const radius = Math.min(width * 0.62, height * 1.15);
      const cx = width / 2;
      const cy = height + radius * 0.30;

      angle += ((now - last) / 1000) * (still ? 0 : 0.12);
      last = now;
      const sin = Math.sin(angle);
      const cos = Math.cos(angle);
      // A fixed tilt, so the northern continents sit where the eye expects.
      const tilt = 0.36;
      const sinT = Math.sin(tilt);
      const cosT = Math.cos(tilt);

      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(255,255,255,0.016)";
      ctx.fill();

      for (const point of points) {
        const x = point.x * cos + point.z * sin;
        const zr = point.z * cos - point.x * sin;
        const y = point.y * cosT - zr * sinT;
        const z = zr * cosT + point.y * sinT;
        if (z <= 0.02) continue;
        const px = cx + x * radius;
        const py = cy - y * radius;
        if (py > height + 2) continue;
        // Dots near the limb are dimmer and smaller, which reads as curvature.
        const depth = Math.sqrt(z);
        ctx.globalAlpha = 0.16 + depth * 0.62;
        ctx.fillStyle = "#38bdf8";
        const size = Math.max(0.7, radius * 0.005 * (0.45 + depth));
        ctx.beginPath();
        ctx.arc(px, py, size, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
      frame = requestAnimationFrame(draw);
    };

    frame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(frame);
  }, []);

  return <canvas ref={ref} className={className} aria-hidden="true" />;
}

export default Globe;

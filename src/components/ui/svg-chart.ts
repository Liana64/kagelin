"use client";

import { useEffect, useRef, useState } from "react";

export interface ChartPoint {
  x: number;
  y: number;
}

export function useChartWidth(fallback = 600): {
  ref: React.RefObject<HTMLDivElement | null>;
  width: number;
} {
  const ref = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(fallback);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const next = Math.round(el.getBoundingClientRect().width);
      if (next > 0) setWidth(next);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  return { ref, width };
}

function computeMonotoneTangents(points: readonly ChartPoint[]): number[] {
  const n = points.length;
  const slopes = new Array<number>(n - 1);
  const dx = new Array<number>(n - 1);

  for (let i = 0; i < n - 1; i++) {
    dx[i] = points[i + 1].x - points[i].x;
    slopes[i] = dx[i] === 0 ? 0 : (points[i + 1].y - points[i].y) / dx[i];
  }

  const m = new Array<number>(n);
  m[0] = slopes[0];
  m[n - 1] = slopes[n - 2];

  for (let i = 1; i < n - 1; i++) {
    if (slopes[i - 1] * slopes[i] <= 0) {
      m[i] = 0;
    } else {
      m[i] = (slopes[i - 1] + slopes[i]) / 2;
    }
  }

  for (let i = 0; i < n - 1; i++) {
    if (slopes[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
    } else {
      const a = m[i] / slopes[i];
      const b = m[i + 1] / slopes[i];
      const h = Math.hypot(a, b);
      if (h > 3) {
        const t = 3 / h;
        m[i] = t * a * slopes[i];
        m[i + 1] = t * b * slopes[i];
      }
    }
  }

  return m;
}

function fmt(n: number): string {
  return Number.isFinite(n) ? String(Math.round(n * 100) / 100) : "0";
}

export function buildMonotonePath(points: readonly ChartPoint[]): string {
  const n = points.length;
  if (n === 0) return "";
  if (n === 1) return `M ${fmt(points[0].x)} ${fmt(points[0].y)}`;
  if (n === 2) {
    return `M ${fmt(points[0].x)} ${fmt(points[0].y)} L ${fmt(points[1].x)} ${fmt(points[1].y)}`;
  }

  const m = computeMonotoneTangents(points);
  let d = `M ${fmt(points[0].x)} ${fmt(points[0].y)}`;
  for (let i = 0; i < n - 1; i++) {
    const stepX = (points[i + 1].x - points[i].x) / 3;
    const cx1 = points[i].x + stepX;
    const cy1 = points[i].y + m[i] * stepX;
    const cx2 = points[i + 1].x - stepX;
    const cy2 = points[i + 1].y - m[i + 1] * stepX;
    d += ` C ${fmt(cx1)} ${fmt(cy1)}, ${fmt(cx2)} ${fmt(cy2)}, ${fmt(points[i + 1].x)} ${fmt(points[i + 1].y)}`;
  }
  return d;
}

export function buildAreaPath(
  points: readonly ChartPoint[],
  baselineY: number,
): string {
  if (points.length === 0) return "";
  if (points.length === 1) {
    const p = points[0];
    return `M ${fmt(p.x)} ${fmt(baselineY)} L ${fmt(p.x)} ${fmt(p.y)} Z`;
  }
  const line = buildMonotonePath(points);
  const last = points[points.length - 1];
  const first = points[0];
  return `${line} L ${fmt(last.x)} ${fmt(baselineY)} L ${fmt(first.x)} ${fmt(baselineY)} Z`;
}

export function buildBandAreaPath(
  topPoints: readonly ChartPoint[],
  bottomPoints: readonly ChartPoint[],
): string {
  if (topPoints.length === 0 || bottomPoints.length === 0) return "";
  if (topPoints.length === 1) {
    return `M ${fmt(topPoints[0].x)} ${fmt(bottomPoints[0].y)} L ${fmt(topPoints[0].x)} ${fmt(topPoints[0].y)} Z`;
  }
  const topLine = buildMonotonePath(topPoints);
  const reversedBottom = [...bottomPoints].reverse();
  const bottomLine = buildMonotonePath(reversedBottom).replace(/^M/, "L");
  return `${topLine} ${bottomLine} Z`;
}

export function computeNiceScale(
  rawMax: number,
  options: { integerOnly?: boolean; tickCount?: number } = {},
): { max: number; ticks: number[] } {
  const { integerOnly = false } = options;
  const tickCount = Math.max(1, Math.floor(options.tickCount ?? 4));
  if (!Number.isFinite(rawMax) || rawMax <= 0) {
    const step = 1;
    return {
      max: step * tickCount,
      ticks: Array.from({ length: tickCount + 1 }, (_, i) => i * step),
    };
  }

  const rawStep = rawMax / tickCount;
  const magnitude = Math.pow(10, Math.floor(Math.log10(rawStep)));
  const normalized = rawStep / magnitude;
  const niceFactor =
    normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  let step = niceFactor * magnitude;
  if (integerOnly) {
    step = Math.max(1, Math.ceil(step));
  }
  const max = Math.round(step * tickCount * 1e9) / 1e9;
  const ticks = Array.from(
    { length: tickCount + 1 },
    (_, i) => Math.round(i * step * 1e9) / 1e9,
  );
  return { max, ticks };
}

export function xForIndex(
  index: number,
  count: number,
  padLeft: number,
  plotWidth: number,
): number {
  if (count <= 1) return padLeft + plotWidth / 2;
  return padLeft + (index / (count - 1)) * plotWidth;
}

export function yForValue(
  value: number,
  max: number,
  padTop: number,
  plotHeight: number,
): number {
  if (!Number.isFinite(value) || !Number.isFinite(max) || max <= 0) {
    return padTop + plotHeight;
  }
  const clamped = Math.max(0, Math.min(max, value));
  return padTop + plotHeight - (clamped / max) * plotHeight;
}

export function resolveIndexFromClientX(
  clientX: number,
  svg: SVGSVGElement,
  viewWidth: number,
  padLeft: number,
  plotWidth: number,
  count: number,
): number {
  if (count <= 1) return 0;
  const rect = svg.getBoundingClientRect();
  if (rect.width <= 0 || plotWidth <= 0) return 0;
  const relX = ((clientX - rect.left) / rect.width) * viewWidth;
  const ratio = Math.max(0, Math.min(1, (relX - padLeft) / plotWidth));
  return Math.round(ratio * (count - 1));
}

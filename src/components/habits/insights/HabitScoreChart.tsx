"use client";

import { useMemo, useState, useRef, useEffect } from "react";
import { format, parseISO } from "date-fns";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState } from "@/components/ui/EmptyState";
import { AnimatedNumber } from "@/components/ui/animated-number";
import { computeScores } from "@/lib/utils/habit-score";
import { computeTickInterval } from "@/lib/utils/chart-ticks";
import { useIsMobile } from "@/lib/hooks/useIsMobile";
import { useHaptic } from "@/lib/hooks/useHaptic";
import type { Habit, HabitEntry } from "@/lib/types/habit";
import { LineChart as LineChartIcon } from "lucide-react";
import {
  buildAreaPath,
  buildMonotonePath,
  resolveIndexFromClientX,
  useChartWidth,
  xForIndex,
  yForValue,
} from "@/components/ui/svg-chart";

type Period = "week" | "month" | "year";

const PERIOD_SLICE: Record<Period, number> = {
  week: 7,
  month: 30,
  year: 365,
};

const SCRUB_REVERT_DELAY_MS = 2500;
const Y_TICKS = [0, 25, 50, 75, 100] as const;

function isPeriod(val: string): val is Period {
  return val === "week" || val === "month" || val === "year";
}

interface HabitScoreChartProps {
  habit: Habit;
  entries: HabitEntry[];
}

interface ScorePoint {
  date: string;
  score: number;
}

export function HabitScoreChart({ habit, entries }: HabitScoreChartProps) {
  const [period, setPeriod] = useState<Period>("month");
  const [activePoint, setActivePoint] = useState<ScorePoint | null>(null);
  const revertTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const isMobile = useIsMobile();
  const { trigger } = useHaptic();
  const { ref: containerRef, width } = useChartWidth(520);

  const clearRevertTimer = () => {
    if (revertTimerRef.current) {
      clearTimeout(revertTimerRef.current);
      revertTimerRef.current = null;
    }
  };

  useEffect(() => clearRevertTimer, []);

  const fullSeries = useMemo(
    () => computeScores(habit, entries),
    [habit, entries],
  );
  const slice = PERIOD_SLICE[period];
  const data: ScorePoint[] = useMemo(
    () =>
      fullSeries.slice(-slice).map((d) => ({
        date: d.date,
        score: Math.round(d.value * 100),
      })),
    [fullSeries, slice],
  );

  const gradientId = `scoreGradient-${habit.id}`;

  const height = 200;
  const padTop = 8;
  const padRight = 10;
  const padBottom = 26;
  const padLeft = 38;
  const plotWidth = Math.max(1, width - padLeft - padRight);
  const plotHeight = Math.max(1, height - padTop - padBottom);
  const baselineY = padTop + plotHeight;

  const points = useMemo(
    () =>
      data.map((d, i) => ({
        x: xForIndex(i, data.length, padLeft, plotWidth),
        y: yForValue(d.score, 100, padTop, plotHeight),
      })),
    [data, padLeft, plotWidth, padTop, plotHeight],
  );

  const areaPath = useMemo(
    () => buildAreaPath(points, baselineY),
    [points, baselineY],
  );
  const linePath = useMemo(() => buildMonotonePath(points), [points]);
  const tickInterval = computeTickInterval(data.length, isMobile ? 4 : 7);

  const selectByClientX = (clientX: number, svg: SVGSVGElement) => {
    clearRevertTimer();
    const idx = resolveIndexFromClientX(
      clientX,
      svg,
      width,
      padLeft,
      plotWidth,
      data.length,
    );
    const point = data[idx];
    if (point && point.date !== activePoint?.date) {
      setActivePoint(point);
      if (isMobile) {
        trigger("tick");
      }
    }
  };

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    selectByClientX(e.clientX, e.currentTarget);
  };

  const handleTouch = (e: React.TouchEvent<SVGSVGElement>) => {
    const touch = e.touches[0] ?? e.changedTouches[0];
    selectByClientX(touch ? touch.clientX : 0, e.currentTarget);
  };

  const handleChartLeave = () => {
    clearRevertTimer();
    revertTimerRef.current = setTimeout(() => {
      setActivePoint(null);
    }, SCRUB_REVERT_DELAY_MS);
  };

  const handlePeriodChange = (next: string) => {
    if (!isPeriod(next)) return;
    clearRevertTimer();
    setActivePoint(null);
    setPeriod(next);
  };

  if (data.length === 0) {
    return (
      <EmptyState
        icon={LineChartIcon}
        title="No score data"
        description="Log this habit to see your score trend."
        className="py-8 gap-3"
      />
    );
  }

  const activeIdx = activePoint
    ? data.findIndex((d) => d.date === activePoint.date)
    : -1;
  const activeCoord = activeIdx >= 0 ? points[activeIdx] : null;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2 min-h-7">
        <Tabs value={period} onValueChange={handlePeriodChange}>
          <TabsList
            variant="card"
            size="xs"
            pillLayoutId="habit-score-period-pill"
          >
            <TabsTrigger value="week">Week</TabsTrigger>
            <TabsTrigger value="month">Month</TabsTrigger>
            <TabsTrigger value="year">Year</TabsTrigger>
          </TabsList>
        </Tabs>

        {activePoint && (
          <div
            data-testid="score-chart-readout"
            className="text-xs sm:text-sm font-medium text-foreground tabular-nums animate-in fade-in duration-150 flex items-center"
          >
            <span className="text-muted-foreground">
              {format(parseISO(activePoint.date), "MMM d")}
            </span>
            <span className="text-muted-foreground mx-1.5">·</span>
            <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-foreground">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: habit.color }}
                aria-hidden="true"
              />
              <AnimatedNumber
                value={activePoint.score}
                suffix="%"
                duration={160}
              />{" "}
              <span className="font-sans">Score</span>
            </span>
          </div>
        )}
      </div>

      <div ref={containerRef} className="w-full min-w-0 overflow-hidden">
        <svg
          data-testid="area-chart"
          width="100%"
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          className="block select-none touch-pan-y"
          onMouseMove={handleMouseMove}
          onTouchStart={handleTouch}
          onTouchMove={handleTouch}
          onMouseLeave={handleChartLeave}
          onTouchEnd={handleChartLeave}
        >
          <defs>
            <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={habit.color} stopOpacity={0.12} />
              <stop offset="100%" stopColor={habit.color} stopOpacity={0.0} />
            </linearGradient>
          </defs>

          {Y_TICKS.map((tick) => {
            const y = yForValue(tick, 100, padTop, plotHeight);
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  x2={width - padRight}
                  y1={y}
                  y2={y}
                  stroke="hsl(var(--border))"
                  strokeDasharray="3 3"
                />
                <text
                  x={padLeft - 6}
                  y={y + 3}
                  textAnchor="end"
                  fill="hsl(var(--muted-foreground))"
                  fontSize={11}
                  style={{
                    fontFamily: "var(--font-mono)",
                    fontVariantNumeric: "tabular-nums",
                  }}
                >
                  {tick}%
                </text>
              </g>
            );
          })}

          {data.map((d, i) => {
            if (i % (tickInterval + 1) !== 0) return null;
            const x = xForIndex(i, data.length, padLeft, plotWidth);
            return (
              <text
                key={d.date}
                x={x}
                y={height - 6}
                textAnchor="middle"
                fill="hsl(var(--muted-foreground))"
                fontSize={11}
                style={{
                  fontFamily: "var(--font-mono)",
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {format(parseISO(d.date), "MMM d")}
              </text>
            );
          })}

          <path d={areaPath} fill={`url(#${gradientId})`} stroke="none" />
          <path
            data-testid="area"
            data-stroke={habit.color}
            data-fill={`url(#${gradientId})`}
            d={linePath}
            fill="none"
            stroke={habit.color}
            strokeWidth={2}
            strokeLinecap="round"
          />

          {activeCoord && (
            <g pointerEvents="none">
              <line
                x1={activeCoord.x}
                x2={activeCoord.x}
                y1={padTop}
                y2={baselineY}
                stroke="hsl(var(--border))"
                strokeWidth={1}
                strokeDasharray="2 2"
              />
              <circle
                cx={activeCoord.x}
                cy={activeCoord.y}
                r={4}
                fill={habit.color}
                stroke="hsl(var(--card))"
                strokeWidth={2}
              />
            </g>
          )}
        </svg>
      </div>
    </div>
  );
}

"use client";

import { useMemo, useState, useRef, useEffect } from "react";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { computeTickInterval } from "@/lib/utils/chart-ticks";
import {
  aggregateTrendData,
  type AggregatedTrendPoint,
  type TrendDataPoint,
} from "@/lib/utils/chart-aggregation";
import { useIsMobile } from "@/lib/hooks/useIsMobile";
import { useHaptic } from "@/lib/hooks/useHaptic";
import { EmptyState } from "@/components/ui/EmptyState";
import { LineChart as LineChartIcon } from "lucide-react";
import type { StatsPeriod } from "@/lib/types/stats";
import { AnimatedNumber } from "@/components/ui/animated-number";
import {
  buildAreaPath,
  buildMonotonePath,
  computeNiceScale,
  resolveIndexFromClientX,
  useChartWidth,
  xForIndex,
  yForValue,
} from "@/components/ui/svg-chart";

function FocusTrendTooltip({ point }: { point: AggregatedTrendPoint }) {
  return (
    <div className="rounded-lg border border-border-strong bg-popover px-3 py-2 text-xs text-popover-foreground shadow-sm">
      <div className="mb-1.5 font-mono text-[11px] text-muted-foreground">
        {point.tooltipLabel}
      </div>
      <div className="space-y-1">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-brand" />
            <span className="text-muted-foreground">Focus hours</span>
          </div>
          <span className="font-mono font-medium tabular-nums text-foreground">
            {point.hours}h
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-muted-foreground" />
            <span className="text-muted-foreground">Tasks completed</span>
          </div>
          <span className="font-mono font-medium tabular-nums text-foreground">
            {point.tasksCompleted}
          </span>
        </div>
      </div>
    </div>
  );
}

interface FocusTrendChartProps {
  data: TrendDataPoint[];
  periodLabel?: string;
  period?: StatsPeriod;
  className?: string;
}

export function FocusTrendChart({
  data,
  periodLabel = "Last 7 days (ends today)",
  period = "7d",
  className,
}: FocusTrendChartProps) {
  const hasData = data.some((d) => d.hours > 0 || d.tasksCompleted > 0);
  const isMobile = useIsMobile();
  const { trigger } = useHaptic();
  const { ref: containerRef, width } = useChartWidth(600);

  const [activeSelection, setActiveSelection] = useState<{
    period: StatsPeriod;
    date: string;
  } | null>(null);
  const revertTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearRevertTimer = () => {
    if (revertTimerRef.current) {
      clearTimeout(revertTimerRef.current);
      revertTimerRef.current = null;
    }
  };

  useEffect(() => clearRevertTimer, []);

  const chartData = useMemo(
    () => aggregateTrendData(data, period),
    [data, period],
  );

  const activeIndex = useMemo(() => {
    if (!activeSelection || activeSelection.period !== period) return -1;
    return chartData.findIndex((d) => d.date === activeSelection.date);
  }, [activeSelection, period, chartData]);

  const activePoint = activeIndex >= 0 ? chartData[activeIndex] : null;

  const tickInterval = computeTickInterval(chartData.length, isMobile ? 4 : 8);

  const height = isMobile ? 230 : 200;
  const padTop = 12;
  const padBottom = 26;
  const padLeft = isMobile ? 30 : 38;
  const padRight = isMobile ? 24 : 30;
  const plotWidth = Math.max(1, width - padLeft - padRight);
  const plotHeight = Math.max(1, height - padTop - padBottom);
  const baselineY = padTop + plotHeight;

  const hoursScale = useMemo(
    () =>
      computeNiceScale(
        chartData.reduce((m, d) => Math.max(m, d.hours), 0),
        { tickCount: 4 },
      ),
    [chartData],
  );

  const tasksScale = useMemo(
    () =>
      computeNiceScale(
        chartData.reduce((m, d) => Math.max(m, d.tasksCompleted), 0),
        { integerOnly: true, tickCount: 4 },
      ),
    [chartData],
  );

  const hoursPoints = useMemo(
    () =>
      chartData.map((d, i) => ({
        x: xForIndex(i, chartData.length, padLeft, plotWidth),
        y: yForValue(d.hours, hoursScale.max, padTop, plotHeight),
      })),
    [chartData, padLeft, plotWidth, hoursScale.max, padTop, plotHeight],
  );

  const tasksPoints = useMemo(
    () =>
      chartData.map((d, i) => ({
        x: xForIndex(i, chartData.length, padLeft, plotWidth),
        y: yForValue(d.tasksCompleted, tasksScale.max, padTop, plotHeight),
      })),
    [chartData, padLeft, plotWidth, tasksScale.max, padTop, plotHeight],
  );

  const areaPath = useMemo(
    () => buildAreaPath(hoursPoints, baselineY),
    [hoursPoints, baselineY],
  );
  const hoursLinePath = useMemo(
    () => buildMonotonePath(hoursPoints),
    [hoursPoints],
  );
  const tasksLinePath = useMemo(
    () => buildMonotonePath(tasksPoints),
    [tasksPoints],
  );

  const selectByClientX = (clientX: number, svg: SVGSVGElement) => {
    const idx = resolveIndexFromClientX(
      clientX,
      svg,
      width,
      padLeft,
      plotWidth,
      chartData.length,
    );
    const point = chartData[idx];
    if (point && point.date !== activePoint?.date) {
      clearRevertTimer();
      setActiveSelection({ period, date: point.date });
      if (isMobile) {
        trigger("tick");
      }
    }
  };

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    selectByClientX(e.clientX, e.currentTarget);
  };

  const handleTouchMove = (e: React.TouchEvent<SVGSVGElement>) => {
    const touch = e.touches[0] ?? e.changedTouches[0];
    selectByClientX(touch ? touch.clientX : 0, e.currentTarget);
  };

  const handleChartLeave = () => {
    clearRevertTimer();
    revertTimerRef.current = setTimeout(() => {
      setActiveSelection(null);
    }, 1500);
  };

  const activeX = activeIndex >= 0 ? hoursPoints[activeIndex]?.x : null;
  const activeHoursY = activeIndex >= 0 ? hoursPoints[activeIndex]?.y : null;
  const activeTasksY = activeIndex >= 0 ? tasksPoints[activeIndex]?.y : null;
  const tooltipLeftPct =
    activeX != null && width > 0
      ? Math.max(14, Math.min(86, (activeX / width) * 100))
      : 50;

  return (
    <Card className={cn("p-4 sm:p-6 border-border", className)}>
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div>
            <h3 className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
              Trend
            </h3>
            {activePoint ? (
              <p
                data-testid="scrub-readout"
                className="text-sm font-medium text-foreground mt-1 tabular-nums animate-in fade-in duration-150"
              >
                <span className="font-mono text-muted-foreground mr-1.5">
                  {activePoint.tooltipLabel}:
                </span>
                <span className="font-mono text-brand-text font-semibold">
                  <AnimatedNumber
                    value={activePoint.hours}
                    suffix="h"
                    duration={160}
                  />
                </span>
                <span className="text-muted-foreground mx-1.5">•</span>
                <span>
                  <span className="font-mono">
                    <AnimatedNumber
                      value={activePoint.tasksCompleted}
                      duration={160}
                    />
                  </span>{" "}
                  {activePoint.tasksCompleted === 1 ? "task" : "tasks"}
                </span>
              </p>
            ) : (
              <p className="text-sm text-muted-foreground mt-1">
                {periodLabel} focus and task trend
              </p>
            )}
          </div>
          {hasData && (
            <div className="flex items-center gap-4 text-xs text-muted-foreground">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-brand" />
                Focus hours
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-muted-foreground" />
                Tasks completed
              </span>
            </div>
          )}
        </div>

        {!hasData ? (
          <EmptyState
            icon={LineChartIcon}
            title="No activity yet"
            description="Complete a focus session or task to see your trend here."
            className="py-8 gap-3"
          />
        ) : (
          <div
            ref={containerRef}
            className="relative w-full min-w-0 overflow-hidden"
          >
            <div className="sr-only">
              <table className="sr-only">
                <caption className="sr-only">
                  {periodLabel} Focus and Task Trend Summary
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Date</th>
                    <th scope="col">Focus Hours</th>
                    <th scope="col">Tasks Completed</th>
                  </tr>
                </thead>
                <tbody>
                  {chartData.map((d) => (
                    <tr key={d.date}>
                      <td>{d.label}</td>
                      <td>{d.hours} hours</td>
                      <td>{d.tasksCompleted} tasks</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {!isMobile && activePoint && (
              <div
                className="pointer-events-none absolute top-1 z-10 -translate-x-1/2"
                style={{ left: `${tooltipLeftPct}%` }}
              >
                <FocusTrendTooltip point={activePoint} />
              </div>
            )}

            <svg
              data-testid="composed-chart"
              aria-hidden="true"
              width="100%"
              height={height}
              viewBox={`0 0 ${width} ${height}`}
              className="block select-none touch-pan-y"
              onMouseMove={handleMouseMove}
              onTouchStart={handleTouchMove}
              onTouchMove={handleTouchMove}
              onMouseLeave={handleChartLeave}
              onTouchEnd={handleChartLeave}
            >
              <defs>
                <linearGradient id="focusGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop
                    offset="0%"
                    stopColor="hsl(var(--brand))"
                    stopOpacity={0.12}
                  />
                  <stop
                    offset="100%"
                    stopColor="hsl(var(--brand))"
                    stopOpacity={0}
                  />
                </linearGradient>
              </defs>

              {hoursScale.ticks.map((tick) => {
                const y = yForValue(tick, hoursScale.max, padTop, plotHeight);
                return (
                  <g key={`h-${tick}`}>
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
                      {tick}h
                    </text>
                  </g>
                );
              })}

              {tasksScale.ticks.map((tick) => {
                const y = yForValue(tick, tasksScale.max, padTop, plotHeight);
                return (
                  <text
                    key={`t-${tick}`}
                    x={width - padRight + 6}
                    y={y + 3}
                    textAnchor="start"
                    fill="hsl(var(--muted-foreground))"
                    fontSize={11}
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {tick}
                  </text>
                );
              })}

              {chartData.map((d, i) => {
                if (i % (tickInterval + 1) !== 0) return null;
                const x = xForIndex(i, chartData.length, padLeft, plotWidth);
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
                    {d.label}
                  </text>
                );
              })}

              <path
                data-testid="area-fill"
                data-fill="url(#focusGradient)"
                data-yaxis="hours"
                d={areaPath}
                fill="url(#focusGradient)"
                stroke="none"
              />
              <path
                data-testid="line-hours"
                data-stroke="hsl(var(--brand))"
                data-yaxis="hours"
                d={hoursLinePath}
                fill="none"
                stroke="hsl(var(--brand))"
                strokeWidth={2.5}
                strokeLinecap="round"
              />
              <path
                data-testid="line-tasksCompleted"
                data-stroke="hsl(var(--muted-foreground))"
                data-yaxis="tasks"
                data-dashed="4 4"
                d={tasksLinePath}
                fill="none"
                stroke="hsl(var(--muted-foreground))"
                strokeWidth={2}
                strokeDasharray="4 4"
                strokeLinecap="round"
              />

              {activeX != null &&
                activeHoursY != null &&
                activeTasksY != null && (
                  <g pointerEvents="none">
                    <line
                      x1={activeX}
                      x2={activeX}
                      y1={padTop}
                      y2={baselineY}
                      stroke="hsl(var(--border))"
                      strokeWidth={1}
                      strokeDasharray="2 2"
                    />
                    <circle
                      cx={activeX}
                      cy={activeTasksY}
                      r={5}
                      fill="hsl(var(--muted-foreground))"
                      stroke="hsl(var(--card))"
                      strokeWidth={2}
                    />
                    <circle
                      cx={activeX}
                      cy={activeHoursY}
                      r={5}
                      fill="hsl(var(--brand))"
                      stroke="hsl(var(--card))"
                      strokeWidth={2}
                    />
                  </g>
                )}
            </svg>
          </div>
        )}
      </div>
    </Card>
  );
}

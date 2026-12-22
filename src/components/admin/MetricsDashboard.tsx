"use client";

import { useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { format, parseISO } from "date-fns";
import { Card } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState } from "@/components/ui/EmptyState";
import { ToggleRow } from "@/components/settings/ToggleRow";
import { useProfile } from "@/lib/hooks/useProfile";
import { notify } from "@/lib/notify";
import { computeTickInterval } from "@/lib/utils/chart-ticks";
import type { AdminMetricsSummary } from "@/lib/admin/metricsQueries";
import {
  buildAreaPath,
  buildBandAreaPath,
  buildMonotonePath,
  computeNiceScale,
  resolveIndexFromClientX,
  useChartWidth,
  xForIndex,
  yForValue,
} from "@/components/ui/svg-chart";
import {
  Smartphone,
  AppWindow,
  Timer,
  CheckCircle2,
  Hourglass,
  UserCheck,
  Activity,
  ShieldCheck,
  Clock,
  TrendingUp,
  ArrowLeft,
  LogIn,
  type LucideIcon,
} from "lucide-react";

interface MetricsDashboardProps {
  summary: AdminMetricsSummary;
  adminEmail?: string;
}

type TimeRange = "7d" | "30d" | "all";
type DailyTrend = AdminMetricsSummary["dailyTrends"][number];

function filterTrends(
  dailyTrends: AdminMetricsSummary["dailyTrends"],
  timeRange: TimeRange,
) {
  if (!dailyTrends || dailyTrends.length === 0) return [];
  if (timeRange === "7d") return dailyTrends.slice(-7);
  if (timeRange === "30d") return dailyTrends.slice(-30);
  return dailyTrends;
}

function safeFormatDate(dateStr: string, formatStr: string): string {
  try {
    return format(parseISO(dateStr), formatStr);
  } catch {
    return dateStr;
  }
}

interface KpiCardProps {
  label: string;
  value: ReactNode;
  subtext: ReactNode;
  icon: LucideIcon;
}

function KpiCard({ label, value, subtext, icon: Icon }: KpiCardProps) {
  return (
    <Card className="p-5 border-border/70 bg-card">
      <div className="flex items-start justify-between">
        <div className="space-y-1">
          <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
            {label}
          </p>
          <p className="text-3xl font-semibold tracking-[-0.02em] font-mono text-foreground">
            {value}
          </p>
          <div className="flex items-center gap-1.5 pt-1 text-xs text-muted-foreground">
            {subtext}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-secondary text-foreground/70 shrink-0">
          <Icon className="w-4 h-4" />
        </div>
      </div>
    </Card>
  );
}

function DailyDevicesChart({ data }: { data: DailyTrend[] }) {
  const { ref, width } = useChartWidth(480);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const height = 220;
  const padTop = 8;
  const padRight = 10;
  const padBottom = 26;
  const padLeft = 32;
  const plotWidth = Math.max(1, width - padLeft - padRight);
  const plotHeight = Math.max(1, height - padTop - padBottom);
  const baselineY = padTop + plotHeight;

  const scale = useMemo(
    () =>
      computeNiceScale(
        data.reduce((m, d) => Math.max(m, d.pwaDevices + d.browserDevices), 0),
        { integerOnly: true, tickCount: 4 },
      ),
    [data],
  );

  const pwaPoints = useMemo(
    () =>
      data.map((d, i) => ({
        x: xForIndex(i, data.length, padLeft, plotWidth),
        y: yForValue(d.pwaDevices, scale.max, padTop, plotHeight),
      })),
    [data, padLeft, plotWidth, scale.max, padTop, plotHeight],
  );

  const totalPoints = useMemo(
    () =>
      data.map((d, i) => ({
        x: xForIndex(i, data.length, padLeft, plotWidth),
        y: yForValue(
          d.pwaDevices + d.browserDevices,
          scale.max,
          padTop,
          plotHeight,
        ),
      })),
    [data, padLeft, plotWidth, scale.max, padTop, plotHeight],
  );

  const pwaArea = useMemo(
    () => buildAreaPath(pwaPoints, baselineY),
    [pwaPoints, baselineY],
  );
  const pwaLine = useMemo(() => buildMonotonePath(pwaPoints), [pwaPoints]);
  const browserBand = useMemo(
    () => buildBandAreaPath(totalPoints, pwaPoints),
    [totalPoints, pwaPoints],
  );
  const totalLine = useMemo(
    () => buildMonotonePath(totalPoints),
    [totalPoints],
  );
  const tickInterval = computeTickInterval(data.length, 6);
  const hovered =
    hoverIdx !== null && hoverIdx < data.length ? data[hoverIdx] : null;
  const hoveredX =
    hoverIdx !== null && hoverIdx < pwaPoints.length
      ? pwaPoints[hoverIdx].x
      : null;

  return (
    <div ref={ref} className="relative w-full min-w-0 h-[220px]">
      {hovered && hoveredX !== null && (
        <div
          className="pointer-events-none absolute top-1 z-10 -translate-x-1/2 rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs shadow-sm"
          style={{
            left: `${Math.max(16, Math.min(84, (hoveredX / width) * 100))}%`,
          }}
        >
          <div className="font-mono text-[11px] text-foreground mb-1">
            {safeFormatDate(hovered.date, "MMM d")}
          </div>
          <div className="text-muted-foreground">
            PWA Devices:{" "}
            <strong className="font-mono text-foreground">
              {hovered.pwaDevices}
            </strong>
          </div>
          <div className="text-muted-foreground">
            Browser Devices:{" "}
            <strong className="font-mono text-foreground">
              {hovered.browserDevices}
            </strong>
          </div>
        </div>
      )}
      <svg
        data-testid="area-chart"
        width="100%"
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        className="block select-none"
        onMouseMove={(e) =>
          setHoverIdx(
            resolveIndexFromClientX(
              e.clientX,
              e.currentTarget,
              width,
              padLeft,
              plotWidth,
              data.length,
            ),
          )
        }
        onMouseLeave={() => setHoverIdx(null)}
      >
        {scale.ticks.map((tick) => {
          const y = yForValue(tick, scale.max, padTop, plotHeight);
          return (
            <text
              key={tick}
              x={padLeft - 6}
              y={y + 3}
              textAnchor="end"
              fill="hsl(var(--muted-foreground))"
              fontSize={11}
            >
              {tick}
            </text>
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
            >
              {safeFormatDate(d.date, "MMM d")}
            </text>
          );
        })}
        <path
          data-testid="area"
          d={pwaArea}
          fill="hsl(var(--brand))"
          fillOpacity={0.25}
        />
        <path
          d={pwaLine}
          fill="none"
          stroke="hsl(var(--brand))"
          strokeWidth={1.75}
        />
        <path
          d={browserBand}
          fill="hsl(var(--muted-foreground))"
          fillOpacity={0.15}
        />
        <path
          d={totalLine}
          fill="none"
          stroke="hsl(var(--muted-foreground))"
          strokeWidth={1.75}
        />
        {hoveredX !== null && (
          <line
            x1={hoveredX}
            x2={hoveredX}
            y1={padTop}
            y2={baselineY}
            stroke="hsl(var(--border))"
            strokeDasharray="2 2"
          />
        )}
      </svg>
    </div>
  );
}

function ThroughputFocusChart({ data }: { data: DailyTrend[] }) {
  const { ref, width } = useChartWidth(480);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const height = 220;
  const padTop = 8;
  const padRight = 30;
  const padBottom = 26;
  const padLeft = 34;
  const plotWidth = Math.max(1, width - padLeft - padRight);
  const plotHeight = Math.max(1, height - padTop - padBottom);
  const baselineY = padTop + plotHeight;

  const hoursScale = useMemo(
    () =>
      computeNiceScale(
        data.reduce((m, d) => Math.max(m, d.focusHours), 0),
        { tickCount: 4 },
      ),
    [data],
  );
  const tasksScale = useMemo(
    () =>
      computeNiceScale(
        data.reduce((m, d) => Math.max(m, d.tasksCompleted), 0),
        { integerOnly: true, tickCount: 4 },
      ),
    [data],
  );

  const hoursPoints = useMemo(
    () =>
      data.map((d, i) => ({
        x: xForIndex(i, data.length, padLeft, plotWidth),
        y: yForValue(d.focusHours, hoursScale.max, padTop, plotHeight),
      })),
    [data, padLeft, plotWidth, hoursScale.max, padTop, plotHeight],
  );
  const tasksPoints = useMemo(
    () =>
      data.map((d, i) => ({
        x: xForIndex(i, data.length, padLeft, plotWidth),
        y: yForValue(d.tasksCompleted, tasksScale.max, padTop, plotHeight),
      })),
    [data, padLeft, plotWidth, tasksScale.max, padTop, plotHeight],
  );

  const hoursLine = useMemo(
    () => buildMonotonePath(hoursPoints),
    [hoursPoints],
  );
  const tasksLine = useMemo(
    () => buildMonotonePath(tasksPoints),
    [tasksPoints],
  );
  const tickInterval = computeTickInterval(data.length, 6);
  const hovered =
    hoverIdx !== null && hoverIdx < data.length ? data[hoverIdx] : null;
  const hoveredX =
    hoverIdx !== null && hoverIdx < hoursPoints.length
      ? hoursPoints[hoverIdx].x
      : null;

  return (
    <div ref={ref} className="relative w-full min-w-0 h-[220px]">
      {hovered && hoveredX !== null && (
        <div
          className="pointer-events-none absolute top-1 z-10 -translate-x-1/2 rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs shadow-sm"
          style={{
            left: `${Math.max(16, Math.min(84, (hoveredX / width) * 100))}%`,
          }}
        >
          <div className="font-mono text-[11px] text-foreground mb-1">
            {safeFormatDate(hovered.date, "MMM d")}
          </div>
          <div className="text-muted-foreground">
            Focus Hours:{" "}
            <strong className="font-mono text-foreground">
              {hovered.focusHours}h
            </strong>
          </div>
          <div className="text-muted-foreground">
            Tasks Completed:{" "}
            <strong className="font-mono text-foreground">
              {hovered.tasksCompleted}
            </strong>
          </div>
        </div>
      )}
      <svg
        data-testid="composed-chart"
        width="100%"
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        className="block select-none"
        onMouseMove={(e) =>
          setHoverIdx(
            resolveIndexFromClientX(
              e.clientX,
              e.currentTarget,
              width,
              padLeft,
              plotWidth,
              data.length,
            ),
          )
        }
        onMouseLeave={() => setHoverIdx(null)}
      >
        {hoursScale.ticks.map((tick) => {
          const y = yForValue(tick, hoursScale.max, padTop, plotHeight);
          return (
            <text
              key={`h-${tick}`}
              x={padLeft - 6}
              y={y + 3}
              textAnchor="end"
              fill="hsl(var(--muted-foreground))"
              fontSize={11}
            >
              {tick}h
            </text>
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
            >
              {tick}
            </text>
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
            >
              {safeFormatDate(d.date, "MMM d")}
            </text>
          );
        })}
        <path
          data-testid="line"
          d={hoursLine}
          fill="none"
          stroke="hsl(var(--brand))"
          strokeWidth={2}
        />
        <path
          d={tasksLine}
          fill="none"
          stroke="hsl(var(--muted-foreground))"
          strokeWidth={1.75}
          strokeDasharray="4 4"
        />
        {hoveredX !== null && hoverIdx !== null && (
          <g pointerEvents="none">
            <line
              x1={hoveredX}
              x2={hoveredX}
              y1={padTop}
              y2={baselineY}
              stroke="hsl(var(--border))"
              strokeDasharray="2 2"
            />
            <circle
              cx={hoveredX}
              cy={hoursPoints[hoverIdx].y}
              r={4}
              fill="hsl(var(--brand))"
            />
            <circle
              cx={hoveredX}
              cy={tasksPoints[hoverIdx].y}
              r={4}
              fill="hsl(var(--muted-foreground))"
            />
          </g>
        )}
      </svg>
    </div>
  );
}

export function MetricsDashboard({
  summary,
  adminEmail,
}: MetricsDashboardProps) {
  const [timeRange, setTimeRange] = useState<TimeRange>("30d");
  const { kpis, dailyTrends, hasData, generatedAt } = summary;
  const { profile, updateSettings } = useProfile();

  const filteredTrends = filterTrends(dailyTrends, timeRange);
  const formattedGeneratedAt = safeFormatDate(
    generatedAt,
    "MMM d, yyyy HH:mm:ss",
  );

  const landsHereAfterLogin = profile?.settings?.adminLandingPage === "metrics";

  const handleLandingPageChange = async (checked: boolean) => {
    try {
      await updateSettings.mutateAsync({
        adminLandingPage: checked ? "metrics" : "tasks",
      });
    } catch {
      notify.error("Failed to update settings");
    }
  };

  return (
    <div className="px-4 md:px-8 py-6 md:py-8 space-y-6 md:space-y-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-border/40">
        <div>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground mb-2 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" strokeWidth={2.25} />
            Tasks
          </Link>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl md:text-3xl font-semibold tracking-[-0.03em] text-foreground">
              Operator Metrics
            </h1>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-brand/10 text-brand border border-brand/20">
              <ShieldCheck className="w-3 h-3" strokeWidth={2.25} />
              Admin
            </span>
          </div>
          <p className="text-sm text-muted-foreground mt-1">
            Anonymous zero-PII telemetry, feature adoption, and engagement
            rollups.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
          {adminEmail && (
            <div className="flex items-center gap-1.5 bg-secondary/50 px-2.5 py-1 rounded-md border border-border/40 font-mono">
              <span className="text-foreground/80">{adminEmail}</span>
            </div>
          )}
          <div className="flex items-center gap-1.5 bg-secondary/30 px-2.5 py-1 rounded-md border border-border">
            <Clock
              className="w-3.5 h-3.5 text-muted-foreground"
              strokeWidth={2.25}
            />
            <span>Updated: {formattedGeneratedAt}</span>
          </div>
        </div>
      </div>

      <div className="max-w-md">
        <ToggleRow
          icon={LogIn}
          title="Land here after login"
          description="Go straight to Operator Metrics instead of Tasks"
          checked={landsHereAfterLogin}
          onChange={handleLandingPageChange}
        />
      </div>

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        <KpiCard
          label="Active Devices"
          value={kpis.activeDevicesToday}
          icon={Smartphone}
          subtext={
            <>
              <span>
                7d:{" "}
                <strong className="text-foreground font-mono">
                  {kpis.activeDevices7d}
                </strong>
              </span>
              <span>•</span>
              <span>
                30d:{" "}
                <strong className="text-foreground font-mono">
                  {kpis.activeDevices30d}
                </strong>
              </span>
            </>
          }
        />

        <KpiCard
          label="PWA Adoption Rate"
          value={`${kpis.pwaRatioPercent}%`}
          icon={AppWindow}
          subtext={
            <>
              <span>
                {kpis.totalPwaDevices} PWA / {kpis.totalBrowserDevices} Web
              </span>
              <span>({kpis.totalPwaInstalls} installs)</span>
            </>
          }
        />

        <KpiCard
          label="Total Focus Time"
          value={`${kpis.totalFocusHours}h`}
          icon={Timer}
          subtext={
            <span>
              Today:{" "}
              <strong className="text-foreground font-mono">
                {kpis.focusHoursToday}h
              </strong>{" "}
              logged
            </span>
          }
        />

        <KpiCard
          label="Tasks Completed"
          value={kpis.totalTasksCompleted}
          icon={CheckCircle2}
          subtext={
            <>
              <span>{kpis.totalTasksCreated} created</span>
              <span>({kpis.taskCompletionRatePercent}% completion)</span>
            </>
          }
        />

        <KpiCard
          label="Timer Completion Rate"
          value={`${kpis.timerCompletionRatePercent}%`}
          icon={Hourglass}
          subtext={
            <>
              <span>{kpis.totalTimerCompleted} done</span>
              <span>•</span>
              <span>{kpis.totalTimerAbandoned} abandoned</span>
            </>
          }
        />

        <KpiCard
          label="Registered Signups"
          value={kpis.totalSignups}
          icon={UserCheck}
          subtext={<span>{kpis.totalHabitsLogged} total habit check-ins</span>}
        />
      </div>

      {/* Main Charts Section */}
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold tracking-[-0.02em] text-foreground">
              Trend Analytics
            </h2>
            <p className="text-xs text-muted-foreground">
              Historical activity aggregated daily.
            </p>
          </div>

          <Tabs
            value={timeRange}
            onValueChange={(val) => setTimeRange(val as TimeRange)}
          >
            <TabsList pillLayoutId="metrics-range-pill">
              <TabsTrigger value="7d">7 Days</TabsTrigger>
              <TabsTrigger value="30d">30 Days</TabsTrigger>
              <TabsTrigger value="all">All History</TabsTrigger>
            </TabsList>
          </Tabs>
        </div>

        {!hasData ? (
          <Card className="p-10 border-border/50">
            <EmptyState
              icon={Activity}
              title="No telemetry recorded yet"
              description="When consented users interact with Kagelin, daily aggregate metrics and device trends will appear here."
              className="py-6"
            />
          </Card>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card className="p-6 border-border/60 bg-card space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
                    Daily Active Devices
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    PWA standalone vs browser launches
                  </p>
                </div>
                <div className="flex items-center gap-3 text-[11px] text-muted-foreground">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-brand" />
                    PWA
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-muted-foreground/60" />
                    Browser
                  </span>
                </div>
              </div>

              <DailyDevicesChart data={filteredTrends} />
            </Card>

            <Card className="p-6 border-border/60 bg-card space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
                    Task Throughput & Focus
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Tasks created, completed, and focus hours
                  </p>
                </div>
                <div className="flex items-center gap-3 text-[11px] text-muted-foreground">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-brand" />
                    Focus (hrs)
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-muted-foreground/80" />
                    Completed
                  </span>
                </div>
              </div>

              <ThroughputFocusChart data={filteredTrends} />
            </Card>
          </div>
        )}
      </div>

      {/* Footer Info */}
      <div className="pt-2 text-xs text-muted-foreground flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-t border-border">
        <div className="flex items-center gap-1.5">
          <TrendingUp
            className="w-3.5 h-3.5 text-muted-foreground/70"
            strokeWidth={2.25}
          />
          <span>
            Calculated from zero-PII client telemetry & daily database rollups.
          </span>
        </div>
        <div>
          <span>Retained events TTL: 30 days. Daily aggregates permanent.</span>
        </div>
      </div>
    </div>
  );
}

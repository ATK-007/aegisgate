"""AegisGate SOC Frontend - Page 14: Health / System Status."""

import { useEffect, useState } from "react";
import { dashboardService } from "@/services/api";
import type { HealthStatus } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";

export function HealthPage() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    dashboardService
      .health()
      .then((data) => setHealth(data))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load health" description={error} />;
  if (!health) return <EmptyState title="No health data" />;

  const allHealthy = Object.values(health.checks).every((v) => v === "ok" || v === "healthy" || v === "ready");

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">System Health</h1>
        <StatusBadge status={allHealthy ? "healthy" : "unhealthy"} />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <MetricCard title="Service" value={health.service} color="blue" />
        <MetricCard title="Status" value={health.status} color={allHealthy ? "green" : "red"} />
        <MetricCard title="Version" value={health.version} color="blue" />
        <MetricCard title="Uptime (s)" value={health.uptime_seconds.toFixed(0)} color="blue" />
        <MetricCard title="Environment" value={health.environment} color="blue" />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Component Checks</h3>
        <div className="space-y-2">
          {Object.entries(health.checks).map(([component, status]) => (
            <div key={component} className="flex items-center justify-between p-3 bg-slate-800 rounded border border-slate-800">
              <span className="text-sm text-slate-300">{component}</span>
              <StatusBadge status={status} size="sm" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

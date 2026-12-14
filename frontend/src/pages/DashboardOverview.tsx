"""AegisGate SOC Frontend - Page 1: Dashboard Overview (KPIs, traffic, health)."""

import { useEffect, useState } from "react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar, XAxis as BarXAxis } from "recharts";
import { dashboardService } from "@/services/api";
import type { ThreatOverview } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";

export function DashboardOverview() {
  const [overview, setOverview] = useState<ThreatOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    dashboardService
      .overview()
      .then((data) => setOverview(data))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load overview" description={error} />;
  if (!overview) return <EmptyState title="No overview data" />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">SOC Overview</h1>
        <StatusBadge status={overview.events_last_24h > 100 ? "high" : "low"} />
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <MetricCard
          title="Total Clients"
          value={overview.total_clients}
          subtitle="Active client profiles"
          color="blue"
        />
        <MetricCard
          title="Blocked Clients"
          value={overview.blocked_clients}
          subtitle="Temporarily blocked"
          color="red"
        />
        <MetricCard
          title="High Risk Clients"
          value={overview.high_risk_clients}
          subtitle="Risk score &gt;= 75"
          color="red"
        />
        <MetricCard
          title="Events (24h)"
          value={overview.events_last_24h}
          subtitle="Security events"
          color="yellow"
        />
        <MetricCard
          title="Critical (24h)"
          value={overview.critical_events_last_24h}
          subtitle="Critical severity"
          color="red"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Threat Types</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview.top_threat_types}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#374151" />
                <XAxis dataKey="name" axisLine={false} tick={{ fontSize: 11, fill: "#6b7280" }} />
                <YAxis axisLine={false} tick={{ fontSize: 11, fill: "#6b7280" }} />
                <Tooltip />
                <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Recent Events</h3>
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {overview.recent_events.length > 0 ? (
              overview.recent_events.slice(0, 8).map((evt) => (
                <div key={evt.id} className="flex items-center justify-between p-2 bg-slate-800/50 rounded border border-slate-800/50">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={evt.severity} size="sm" />
                    <span className="text-xs text-slate-300 truncate max-w-[200px]">
                      {evt.event_type}
                    </span>
                  </div>
                  <span className="text-xs text-slate-500">{evt.risk_score.toFixed(0)}/100</span>
                </div>
              ))
            ) : (
              <EmptyState title="No recent events" description="No security events in the last 24 hours." />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

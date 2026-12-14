"""AegisGate SOC Frontend - Page 3: Threats (threat intelligence & risk scoring)."""

import { useEffect, useState } from "react";
import { threatsService } from "@/services/api";
import type { SecurityEvent } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function Threats() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    threatsService
      .list({ limit: 50 })
      .then((data) => setEvents(data.items))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const criticalCount = events.filter((e) => e.severity === "critical").length;
  const highCount = events.filter((e) => e.severity === "high").length;
  const avgRisk =
    events.length > 0
      ? events.reduce((sum, e) => sum + e.risk_score, 0) / events.length
      : 0;

  const columns = [
    { key: "occurred_at", header: "Time", cell: (item: SecurityEvent) => new Date(item.occurred_at).toLocaleTimeString() },
    { key: "event_type", header: "Event Type", cell: (item: SecurityEvent) => item.event_type },
    { key: "endpoint", header: "Endpoint", cell: (item: SecurityEvent) => item.endpoint },
    { key: "severity", header: "Severity", cell: (item: SecurityEvent) => <StatusBadge status={item.severity} size="sm" /> },
    { key: "risk_score", header: "Risk Score", cell: (item: SecurityEvent) => item.risk_score.toFixed(0) },
    { key: "mitigation", header: "Action", cell: (item: SecurityEvent) => item.mitigation_action },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load threats" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Threat Detection</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard title="Total Events" value={events.length} color="blue" />
        <MetricCard title="Critical" value={criticalCount} color="red" />
        <MetricCard title="High" value={highCount} color="orange" />
        <MetricCard title="Avg Risk Score" value={avgRisk.toFixed(0)} color="yellow" />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Recent Threat Events</h3>
        <DataTable<SecurityEvent> items={events} columns={columns} />
      </div>
    </div>
  );
}

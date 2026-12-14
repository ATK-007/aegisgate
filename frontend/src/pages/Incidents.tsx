"""AegisGate SOC Frontend - Page 4: Incidents (security incident timeline)."""

import { useEffect, useState } from "react";
import { threatsService } from "@/services/api";
import type { SecurityEvent } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function Incidents() {
  const [incidents, setIncidents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    threatsService
      .incidents(50, 0)
      .then((data) => setIncidents(data.items))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const columns = [
    { key: "occurred_at", header: "Time", cell: (item: SecurityEvent) => new Date(item.occurred_at).toLocaleString() },
    { key: "event_type", header: "Event Type", cell: (item: SecurityEvent) => item.event_type },
    { key: "severity", header: "Severity", cell: (item: SecurityEvent) => <StatusBadge status={item.severity} size="sm" /> },
    { key: "risk_score", header: "Risk Score", cell: (item: SecurityEvent) => item.risk_score.toFixed(0) },
    { key: "endpoint", header: "Endpoint", cell: (item: SecurityEvent) => item.endpoint },
    { key: "action", header: "Mitigation", cell: (item: SecurityEvent) => item.mitigation_action },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load incidents" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Security Incidents</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <MetricCard title="Total Incidents" value={incidents.length} color="red" />
        <MetricCard
          title="Critical"
          value={incidents.filter((i) => i.severity === "critical").length}
          color="red"
        />
        <MetricCard
          title="High"
          value={incidents.filter((i) => i.severity === "high").length}
          color="orange"
        />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Incident Timeline</h3>
        <DataTable<SecurityEvent> items={incidents} columns={columns} />
      </div>
    </div>
  );
}

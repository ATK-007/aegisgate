"""AegisGate SOC Frontend - Page 11: Alerts."""

import { useEffect, useState } from "react";
import { alertsService } from "@/services/api";
import type { Alert } from "@/types/api";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    alertsService.list(50, 0).then((data) => setAlerts(data.items)).catch((err) => setError(err.message)).finally(() => setLoading(false));
  }, []);

  const columns = [
    { key: "name", header: "Name", cell: (item: Alert) => item.name },
    { key: "trigger_type", header: "Trigger Type", cell: (item: Alert) => item.trigger_type },
    { key: "min_severity", header: "Min Severity", cell: (item: Alert) => <StatusBadge status={item.min_severity} size="sm" /> },
    { key: "destination", header: "Destination", cell: (item: Alert) => `${item.destination_type}: ${item.destination_target}` },
    { key: "enabled", header: "Enabled", cell: (item: Alert) => <StatusBadge status={item.is_enabled ? "active" : "inactive"} size="sm" /> },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load alerts" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Alerts</h1>
      </div>
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Alert Rules</h3>
        <DataTable<Alert> items={alerts} columns={columns} />
      </div>
    </div>
  );
}

"""AegisGate SOC Frontend - Page 8: Rate-limit Policies."""

import { useEffect, useState } from "react";
import { policiesService } from "@/services/api";
import type { RateLimitPolicy } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function Policies() {
  const [policies, setPolicies] = useState<RateLimitPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    policiesService.list(50, 0).then((data) => setPolicies(data.items)).catch((err) => setError(err.message)).finally(() => setLoading(false));
  }, []);

  const activeCount = policies.filter((p) => p.is_active).length;
  const shadowCount = policies.filter((p) => p.shadow_mode).length;

  const columns = [
    { key: "name", header: "Name", cell: (item: RateLimitPolicy) => item.name },
    { key: "scope", header: "Scope", cell: (item: RateLimitPolicy) => `${item.scope_type}${item.scope_target ? ` (${item.scope_target})` : ""}` },
    { key: "algorithm", header: "Algorithm", cell: (item: RateLimitPolicy) => item.algorithm },
    { key: "quota", header: "Quota", cell: (item: RateLimitPolicy) => item.quota },
    { key: "window", header: "Window (s)", cell: (item: RateLimitPolicy) => item.window_seconds },
    { key: "shadow", header: "Shadow", cell: (item: RateLimitPolicy) => <StatusBadge status={item.shadow_mode ? "active" : "inactive"} size="sm" /> },
    { key: "status", header: "Status", cell: (item: RateLimitPolicy) => <StatusBadge status={item.is_active ? "active" : "inactive"} size="sm" /> },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load policies" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Rate-Limit Policies</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard title="Total Policies" value={policies.length} color="blue" />
        <MetricCard title="Active" value={activeCount} color="green" />
        <MetricCard title="Shadow Mode" value={shadowCount} color="yellow" />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Policies</h3>
        <DataTable<RateLimitPolicy> items={policies} columns={columns} />
      </div>
    </div>
  );
}

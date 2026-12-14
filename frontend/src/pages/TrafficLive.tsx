"""AegisGate SOC Frontend - Page 2: Traffic Live (recent telemetry)."""

import { useEffect, useState } from "react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import { trafficService } from "@/services/api";
import type { TrafficMetric } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function TrafficLive() {
  const [metrics, setMetrics] = useState<TrafficMetric[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    trafficService
      .live(50)
      .then((data) => setMetrics(data))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const totalRequests = metrics.reduce((sum, m) => sum + m.total_requests, 0);
  const totalAllowed = metrics.reduce((sum, m) => sum + m.allowed_requests, 0);
  const totalBlocked = metrics.reduce((sum, m) => sum + m.blocked_requests, 0);

  const columns = [
    { key: "bucket_start", header: "Time", cell: (item: TrafficMetric) => new Date(item.bucket_start).toLocaleTimeString() },
    { key: "endpoint", header: "Endpoint", cell: (item: TrafficMetric) => item.endpoint },
    { key: "total", header: "Total", cell: (item: TrafficMetric) => item.total_requests },
    { key: "allowed", header: "Allowed", cell: (item: TrafficMetric) => item.allowed_requests },
    { key: "blocked", header: "Blocked", cell: (item: TrafficMetric) => item.blocked_requests },
    { key: "p95", header: "P95 Latency", cell: (item: TrafficMetric) => `${item.p95_latency_ms.toFixed(1)}ms` },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load traffic" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Live Traffic</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard title="Total Requests" value={totalRequests} color="blue" />
        <MetricCard title="Allowed" value={totalAllowed} color="green" />
        <MetricCard title="Blocked" value={totalBlocked} color="red" />
        <MetricCard
          title="Block Rate"
          value={totalRequests > 0 ? ((totalBlocked / totalRequests) * 100).toFixed(1) + "%" : "0%"}
          color="yellow"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Traffic Over Time</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={metrics}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#374151" />
                <XAxis dataKey="bucket_start" axisLine={false} tick={{ fontSize: 11, fill: "#6b7280" }} />
                <YAxis axisLine={false} tick={{ fontSize: 11, fill: "#6b7280" }} />
                <Tooltip />
                <Line type="monotone" dataKey="total_requests" stroke="#3b82f6" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="blocked_requests" stroke="#ef4444" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Traffic Detail</h3>
          <DataTable<TrafficMetric> items={metrics} columns={columns} />
        </div>
      </div>
    </div>
  );
}

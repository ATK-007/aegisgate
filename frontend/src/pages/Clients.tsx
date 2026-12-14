"""AegisGate SOC Frontend - Page 5: Clients (client profiles & risk scores)."""

import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { clientsService } from "@/services/api";
import type { ClientListItem } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function Clients() {
  const [clients, setClients] = useState<ClientListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    clientsService
      .list(50, 0)
      .then((data) => setClients(data.items))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const blockedCount = clients.filter((c) => c.is_blocked).length;
  const highRiskCount = clients.filter((c) => c.current_risk_score >= 75).length;
  const allowlistedCount = clients.filter((c) => c.is_allowlisted).length;

  const columns = [
    {
      key: "identifier_hash",
      header: "Client ID",
      cell: (item: ClientListItem) => (
        <span className="text-xs font-mono text-slate-300 truncate max-w-[150px]">
          {item.identifier_hash}
        </span>
      ),
    },
    { key: "risk_score", header: "Risk Score", cell: (item: ClientListItem) => item.current_risk_score.toFixed(0) },
    { key: "multiplier", header: "Adaptive Mult.", cell: (item: ClientListItem) => item.adaptive_multiplier.toFixed(2) },
    { key: "status", header: "Status", cell: (item: ClientListItem) => <StatusBadge status={item.is_blocked ? "blocked" : item.is_allowlisted ? "allowlisted" : "active"} size="sm" /> },
    { key: "actions", header: "Actions", cell: (item: ClientListItem) => (
      <div className="flex items-center gap-2">
        {!item.is_blocked ? (
          <button
            onClick={() => navigate(`/clients/${item.id}/block`)}
            className="px-2 py-1 text-xs text-red-400 hover:bg-red-500/10 rounded border border-red-500/20"
          >
            Block
          </button>
        ) : (
          <button
            onClick={() => navigate(`/clients/${item.id}/block`)}
            className="px-2 py-1 text-xs text-green-400 hover:bg-green-500/10 rounded border border-green-500/20"
          >
            Unblock
          </button>
        )}
      </div>
    )},
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load clients" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Client Management</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard title="Total Clients" value={clients.length} color="blue" />
        <MetricCard title="Blocked" value={blockedCount} color="red" />
        <MetricCard title="High Risk" value={highRiskCount} color="red" />
        <MetricCard title="Allowlisted" value={allowlistedCount} color="green" />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Client Profiles</h3>
        <DataTable<ClientListItem> items={clients} columns={columns} />
      </div>
    </div>
  );
}

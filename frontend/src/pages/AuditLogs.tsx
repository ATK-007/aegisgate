"""AegisGate SOC Frontend - Page 12: Audit Logs."""

import { useEffect, useState } from "react";
import { auditService } from "@/services/api";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function AuditLogs() {
  const [logs, setLogs] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    auditService.list(50, 0).then((data) => setLogs(data.items)).catch((err) => setError(err.message)).finally(() => setLoading(false));
  }, []);

  const columns = [
    { key: "action", header: "Action", cell: (item: any) => item.action },
    { key: "resource_type", header: "Resource Type", cell: (item: any) => item.resource_type },
    { key: "resource_id", header: "Resource ID", cell: (item: any) => item.resource_id },
    { key: "created_at", header: "Created At", cell: (item: any) => new Date(item.created_at).toLocaleString() },
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load audit logs" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Audit Logs</h1>
      </div>
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Tamper-Evident Audit Records</h3>
        <DataTable<any> items={logs} columns={columns} />
      </div>
    </div>
  );
}

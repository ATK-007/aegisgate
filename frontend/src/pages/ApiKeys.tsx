"""AegisGate SOC Frontend - Page 7: API Keys management."""

import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiKeysService } from "@/services/api";
import type { ApiKey } from "@/types/api";
import { MetricCard } from "@/components/MetricCard";
import { StatusBadge } from "@/components/StatusBadge";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";

export function ApiKeys() {
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newKeyName, setNewKeyName] = useState("");
  const [creating, setCreating] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    apiKeysService.list(50, 0).then((data) => setKeys(data.items)).catch((err) => setError(err.message)).finally(() => setLoading(false));
  }, []);

  const activeCount = keys.filter((k) => k.is_active).length;
  const revokedCount = keys.filter((k) => !k.is_active).length;

  const columns = [
    { key: "name", header: "Name", cell: (item: ApiKey) => item.name },
    { key: "prefix", header: "Prefix", cell: (item: ApiKey) => <span className="text-xs font-mono text-slate-300">{item.key_prefix}</span> },
    { key: "status", header: "Status", cell: (item: ApiKey) => <StatusBadge status={item.is_active ? "active" : "revoked"} size="sm" /> },
    { key: "created", header: "Created", cell: (item: ApiKey) => new Date(item.created_at).toLocaleDateString() },
    { key: "actions", header: "Actions", cell: (item: ApiKey) => (
      <button
        onClick={() => apiKeysService.revoke(item.id).then(() => {
          setKeys(keys.map((k) => (k.id === item.id ? { ...k, is_active: false } : k)));
        }).catch((err) => setError(err.message))}
        className="px-2 py-1 text-xs text-red-400 hover:bg-red-500/10 rounded border border-red-500/20"
      >
        Revoke
      </button>
    )},
  ];

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Unable to load API keys" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">API Keys</h1>
          <p className="text-xs text-slate-500">Manage tenant API keys</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <MetricCard title="Total Keys" value={keys.length} color="blue" />
        <MetricCard title="Active" value={activeCount} color="green" />
        <MetricCard title="Revoked" value={revokedCount} color="red" />
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Create New API Key</h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!newKeyName.trim()) return;
            setCreating(true);
            apiKeysService
              .create({ name: newKeyName })
              .then((created) => {
                setKeys([created, ...keys]);
                setNewKeyName("");
                alert(`New API key created:\n${created.key}\n\nSave it now - it won't be shown again.`);
              })
              .catch((err) => setError(err.message))
              .finally(() => setCreating(false));
          }}
          className="flex gap-2"
        >
          <input
            type="text"
            required
            value={newKeyName}
            onChange={(e) => setNewKeyName(e.target.value)}
            placeholder="Key name"
            className="flex-1 px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={creating}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-700 disabled:text-slate-500 text-white font-medium rounded-md"
          >
            {creating ? "Creating..." : "Create"}
          </button>
        </form>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Existing Keys</h3>
        <DataTable<ApiKey> items={keys} columns={columns} />
      </div>
    </div>
  );
}

"""AegisGate SOC Frontend - Page 6: Client Block / Unblock."""

import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { clientsService } from "@/services/api";
import type { ClientListItem } from "@/types/api";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";

export function ClientBlock() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [client, setClient] = useState<ClientListItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [duration, setDuration] = useState(3600);
  const [submitting, setSubmitting] = useState(false);
  const [success, setSuccess] = useState(false);

  useEffect(() => {
    if (!id) return;
    // We need to look up the client - for now we'll show a block form
    // In a real app we'd fetch the client detail first
    setLoading(false);
  }, [id]);

  const handleBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!id) return;
    setError("");
    setSubmitting(true);
    try {
      await clientsService.block(id, { reason, duration_seconds: duration });
      setSuccess(true);
    } catch (err: any) {
      setError(err.message ?? "Failed to block client");
    } finally {
      setSubmitting(false);
    }
  };

  const handleUnblock = async () => {
    if (!id) return;
    setError("");
    setSubmitting(true);
    try {
      await clientsService.unblock(id);
      setSuccess(true);
    } catch (err: any) {
      setError(err.message ?? "Failed to unblock client");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingSpinner />;
  if (!id) return <EmptyState title="Client ID not provided" />;

  return (
    <div className="max-w-lg mx-auto space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Manage Client Block</h1>
      </div>

      {error && (
        <div className="p-3 rounded bg-red-500/10 border border-red-500/20 text-red-400 text-sm">
          {error}
        </div>
      )}

      {success && (
        <div className="p-3 rounded bg-green-500/10 border border-green-500/20 text-green-400 text-sm">
          Client block status updated successfully.
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-6">
        <h3 className="text-sm font-medium text-slate-300 mb-4">
          Client ID: <span className="font-mono text-sm">{id}</span>
        </h3>

        <form onSubmit={handleBlock} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              Reason
            </label>
            <textarea
              required
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={3}
              className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
              placeholder="Reason for blocking this client"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              Duration (seconds)
            </label>
            <input
              type="number"
              required
              min="60"
              max="604800"
              value={duration}
              onChange={(e) => setDuration(parseInt(e.target.value) || 3600)}
              className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full py-3 px-4 bg-red-600 hover:bg-red-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors"
          >
            {submitting ? "Processing..." : "Block Client"}
          </button>
        </form>

        <button
          onClick={handleUnblock}
          disabled={submitting}
          className="mt-3 w-full py-3 px-4 bg-green-600 hover:bg-green-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors"
        >
          {submitting ? "Processing..." : "Unblock Client"}
        </button>
      </div>

      <button
        onClick={() => navigate("/clients")}
        className="text-sm text-blue-400 hover:text-blue-300"
      >
        ← Back to Clients
      </button>
    </div>
  );
}

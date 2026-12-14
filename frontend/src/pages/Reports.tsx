"""AegisGate SOC Frontend - Page 13: Reports (PDF/CSV export)."""

import { useState } from "react";
import { reportsService } from "@/services/api";
import { LoadingSpinner } from "@/components/LoadingSpinner";

export function Reports() {
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const handleExport = async (format: "pdf" | "csv") => {
    setLoading(true);
    setMessage(null);
    try {
      const blob = await reportsService.export(format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `aegisgate-report.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setMessage(`Report exported as ${format.toUpperCase()}`);
    } catch (err: any) {
      setMessage(`Export failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-lg mx-auto space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Security Reports</h1>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg p-6">
        <h3 className="text-sm font-medium text-slate-300 mb-4">Export Reports</h3>
        <p className="text-sm text-slate-400 mb-6">
          Generate tamper-evident PDF or CSV security reports for SOC review and compliance.
        </p>
        <div className="flex gap-3">
          <button
            onClick={() => handleExport("pdf")}
            disabled={loading}
            className="flex-1 py-3 px-4 bg-red-600 hover:bg-red-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors"
          >
            {loading ? "Generating PDF..." : "Export PDF Report"}
          </button>
          <button
            onClick={() => handleExport("csv")}
            disabled={loading}
            className="flex-1 py-3 px-4 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors"
          >
            {loading ? "Generating CSV..." : "Export CSV Report"}
          </button>
        </div>
        {message && (
          <div className="mt-4 p-3 rounded bg-blue-500/10 border border-blue-500/20 text-blue-400 text-sm">
            {message}
          </div>
        )}
      </div>
    </div>
  );
}

"""AegisGate SOC Frontend - Page 9: Policy Simulator."""

import { useEffect, useState } from "react";
import { simulatorService } from "@/services/api";
import type { SimulatePolicyRequest, SimulatedTrafficSample } from "@/types/api";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { EmptyState } from "@/components/EmptyState";

const SAMPLE_TRAFFIC: SimulatedTrafficSample[] = [
  { client_id: "client-1", path: "/api/v1/demo/data", method: "GET", timestamp: 1000 },
  { client_id: "client-1", path: "/api/v1/demo/data", method: "GET", timestamp: 1001 },
  { client_id: "client-1", path: "/api/v1/demo/data", method: "GET", timestamp: 1002 },
  { client_id: "client-2", path: "/api/v1/auth/login", method: "POST", timestamp: 1000 },
  { client_id: "client-2", path: "/api/v1/auth/login", method: "POST", timestamp: 1001 },
  { client_id: "client-3", path: "/api/v1/demo/search", method: "GET", timestamp: 1000 },
  { client_id: "client-3", path: "/api/v1/demo/search", method: "GET", timestamp: 1001 },
  { client_id: "client-3", path: "/api/v1/demo/search", method: "GET", timestamp: 1002 },
  { client_id: "client-3", path: "/api/v1/demo/search", method: "GET", timestamp: 1003 },
  { client_id: "client-4", path: "/api/v1/demo/heavy-compute", method: "POST", timestamp: 1000 },
];

export function PolicySimulator() {
  const [quota, setQuota] = useState(100);
  const [windowSeconds, setWindowSeconds] = useState(60);
  const [algorithm, setAlgorithm] = useState("sliding_window");
  const [cost, setCost] = useState(1);
  const [useAdaptive, setUseAdaptive] = useState(false);
  const [riskByClient, setRiskByClient] = useState<Record<string, number>>({});
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRun = async () => {
    setError("");
    setLoading(true);
    try {
      const data: any = {
        policy_id: "sim-policy",
        quota,
        window_seconds: windowSeconds,
        algorithm,
        cost,
        traffic: SAMPLE_TRAFFIC,
        risk_score_by_client: useAdaptive ? riskByClient : undefined,
        use_adaptive: useAdaptive,
      };
      const res = await simulatorService.run(data);
      setResult(res);
    } catch (err: any) {
      setError(err.message ?? "Simulation failed");
    } finally {
      setLoading(false);
    }
  };

  if (loading) return <LoadingSpinner />;
  if (error) return <EmptyState title="Simulation error" description={error} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">Policy Simulator</h1>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Configure Policy</h3>
          <div className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Quota</label>
              <input
                type="number"
                value={quota}
                onChange={(e) => setQuota(parseInt(e.target.value) || 1)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Window (seconds)</label>
              <input
                type="number"
                value={windowSeconds}
                onChange={(e) => setWindowSeconds(parseInt(e.target.value) || 60)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Algorithm</label>
              <select
                value={algorithm}
                onChange={(e) => setAlgorithm(e.target.value)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="fixed_window">Fixed Window</option>
                <option value="sliding_window">Sliding Window</option>
                <option value="token_bucket">Token Bucket</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Request Cost</label>
              <input
                type="number"
                value={cost}
                onChange={(e) => setCost(parseInt(e.target.value) || 1)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>
            <div className="flex items-center gap-2">
              <input
                id="adaptive"
                type="checkbox"
                checked={useAdaptive}
                onChange={(e) => setUseAdaptive(e.target.checked)}
                className="w-4 h-4 rounded bg-slate-800 border-slate-600 text-blue-500 focus:ring-blue-500"
              />
              <label htmlFor="adaptive" className="text-sm text-slate-300">
                Use adaptive risk scoring
              </label>
            </div>
            {useAdaptive && (
              <div className="pt-3 border-t border-slate-800">
                <label className="block text-xs font-medium text-slate-400 mb-1">Risk scores by client</label>
                <div className="space-y-2">
                  {SAMPLE_TRAFFIC.map((t, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <span className="text-xs font-mono text-slate-400">{t.client_id}</span>
                      <input
                        type="number"
                        min="0"
                        max="100"
                        value={riskByClient[t.client_id] || 0}
                        onChange={(e) => setRiskByClient({ ...riskByClient, [t.client_id]: parseInt(e.target.value) || 0 })}
                        className="w-20 px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-xs focus:outline-none focus:border-blue-500"
                      />
                    </div>
                  ))}
                </div>
              </div>
            )}
            <button
              onClick={handleRun}
              disabled={loading}
              className="w-full py-3 px-4 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors mt-4"
            >
              {loading ? "Running..." : "Run Simulation"}
            </button>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-300 mb-4">Simulation Results</h3>
          {!result ? (
            <EmptyState title="No results" description="Configure a policy and run the simulation to see impact preview." />
          ) : (
            <div className="grid grid-cols-3 gap-4 mb-4">
              <div className="bg-slate-800 p-3 rounded">
                <div className="text-xs text-slate-400">Total Requests</div>
                <div className="text-xl font-bold text-slate-100">{result.total_requests}</div>
              </div>
              <div className="bg-slate-800 p-3 rounded">
                <div className="text-xs text-slate-400">Allowed</div>
                <div className="text-xl font-bold text-green-400">{result.allowed_requests}</div>
              </div>
              <div className="bg-slate-800 p-3 rounded">
                <div className="text-xs text-slate-400">Blocked</div>
                <div className="text-xl font-bold text-red-400">{result.blocked_requests}</div>
              </div>
            </div>
            <div className="bg-slate-800 p-3 rounded">
              <div className="text-xs text-slate-400">Block Rate</div>
              <div className="text-xl font-bold text-slate-100">
                {(result.block_rate * 100).toFixed(1)}%
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

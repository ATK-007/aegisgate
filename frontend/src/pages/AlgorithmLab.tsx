"""AegisGate SOC Frontend - Page 11: Interactive Algorithm Lab (Algorithm Simulator)."""

import { useState, useCallback, useEffect, useRef } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import {
  Play,
  Pause,
  Stop,
  SkipForward,
  FastForward,
  RefreshCw,
  Download,
  FileText,
  Info,
} from "lucide-react";
import {
  simulateAll,
  generateTraffic,
  TrafficPatternConfig,
  AlgorithmConfig,
  exportResultsToCSV,
  exportResultsToJSON,
  AlgorithmResult,
  SimulationEvent,
} from "@/services/algorithmSimulator";

// Default configuration
const DEFAULT_CONFIG: AlgorithmConfig = {
  quota: 10,
  windowSeconds: 10,
  cost: 1,
  burstCapacity: 10,
  refillRate: 1, // tokens per second
};

const DEFAULT_TRAFFIC: TrafficPatternConfig = {
  duration: 60,
  rate: 1, // 1 request per second
  pattern: "steady",
};

// Speed options (real-time multiplier)
const SPEED_OPTIONS = [0.5, 1, 2, 5, 10];

interface AlgorithmState {
  name: string;
  color: string;
  icon: string;
  description: string;
  howItWorks: string;
}

const ALGORITHM_INFO: Record<string, AlgorithmState> = {
  fixed_window: {
    name: "Fixed Window",
    color: "#3b82f6",
    icon: "🪟",
    description:
      "Divides time into fixed-size buckets. Each bucket has a quota. Simple but allows up to 2× burst at window boundaries.",
    howItWorks:
      "Requests are counted within fixed time windows. When a window expires, the counter resets. Clients can burst at the boundary between two windows (up to 2× quota).",
  },
  sliding_window: {
    name: "Sliding Window Log",
    color: "#10b981",
    icon: "📜",
    description:
      "Tracks exact request timestamps in a rolling window. Eliminates boundary bursts but requires O(m) storage per client.",
    howItWorks:
      "Maintains a log of request timestamps within the sliding window. Old entries are evicted as the window moves forward, giving exact rolling-window enforcement.",
  },
  token_bucket: {
    name: "Token Bucket",
    color: "#f59e0b",
    icon: "🪣",
    description:
      "Tokens refill continuously at a fixed rate. Clients can burst up to bucket capacity but are constrained by long-term average rate.",
    howItWorks:
      "Tokens are added to the bucket at a steady rate. Each request consumes a token. If the bucket is empty, the request is rejected until more tokens refill.",
  },
};

export function AlgorithmLab() {
  // Configuration state
  const [config, setConfig] = useState<AlgorithmConfig>({ ...DEFAULT_CONFIG });
  const [trafficPattern, setTrafficPattern] = useState<TrafficPatternConfig>({
    ...DEFAULT_TRAFFIC,
  });

  // Simulation state
  const [results, setResults] = useState<Record<string, AlgorithmResult> | null>(
    null,
  );
  const [currentStep, setCurrentStep] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [totalSteps, setTotalSteps] = useState(0);

  // Refs for animation frame timing
  const lastTimeRef = useRef<number>(0);

  // Generate traffic and run simulation
  const runSimulation = useCallback(() => {
    const times = generateTraffic(trafficPattern);
    const simResults = simulateAll(config, times);
    setResults(simResults);
    setCurrentStep(0);
    setTotalSteps(times.length);
    setIsPlaying(false);
  }, [config, trafficPattern]);

  // Run simulation on mount and when config/traffic changes
  useEffect(() => {
    runSimulation();
  }, [runSimulation]);

  // Play/pause controls
  const togglePlay = useCallback(() => {
    setIsPlaying((prev) => !prev);
  }, []);

  const stepForward = useCallback(() => {
    if (results && currentStep < totalSteps) {
      setCurrentStep((prev) => Math.min(prev + 1, totalSteps));
    }
  }, [results, currentStep, totalSteps]);

  const resetSimulation = useCallback(() => {
    setCurrentStep(0);
    setIsPlaying(false);
    lastTimeRef.current = 0;
  }, []);

  const handleSpeedChange = useCallback((val: string) => {
    setSpeed(parseFloat(val));
  }, []);

  // Animation loop for auto-play
  useEffect(() => {
    if (!isPlaying || !results || currentStep >= totalSteps) {
      return;
    }

    const handleFrame = (now: number) => {
      const elapsed = now - lastTimeRef.current;
      const intervalMs = (1000 / speed) * 0.8;

      if (elapsed >= intervalMs) {
        lastTimeRef.current = now;
        setCurrentStep((prev) =>
          prev < totalSteps ? prev + 1 : prev,
        );
      }

      if (currentStep < totalSteps) {
        requestAnimationFrame(handleFrame);
      } else {
        setIsPlaying(false);
      }
    };

    lastTimeRef.current = performance.now();
    const rafId = requestAnimationFrame(handleFrame);
    return () => cancelAnimationFrame(rafId);
  }, [isPlaying, results, currentStep, totalSteps, speed]);

  // Get events up to current step for each algorithm
  const getEventsUpToStep = useCallback(
    (result: AlgorithmResult) => {
      return result.events.slice(0, currentStep);
    },
    [currentStep],
  );

  // Compute chart data: remaining quota over time
  const getChartData = useCallback(
    (result: AlgorithmResult) => {
      const events = getEventsUpToStep(result);
      return events.map((e, idx) => ({
        t: e.t,
        remaining: e.remaining,
        allowed: e.allowed ? 1 : 0,
        step: idx + 1,
      }));
    },
    [getEventsUpToStep],
  );

  if (!results) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <div className="animate-spin w-8 h-8 border-4 border-blue-500 border-t-transparent rounded-full"></div>
        <p className="mt-4 text-slate-400">Initializing simulation...</p>
      </div>
    );
  }

  const algoNames: string[] = Object.keys(results) as string[];
  const currentTotalAllowed = algoNames.reduce(
    (sum, name) =>
      sum +
      results[name].events.slice(0, currentStep).filter((e) => e.allowed)
        .length,
    0,
  );
  const currentTotalBlocked = algoNames.reduce(
    (sum, name) =>
      sum +
      results[name].events.slice(0, currentStep).filter((e) => !e.allowed)
        .length,
    0,
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Algorithm Lab</h1>
          <p className="text-sm text-slate-400">
            Interactive comparison of Fixed Window, Sliding Window Log, and Token Bucket rate-limiting algorithms.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => {
              const json = exportResultsToJSON(
                results as Record<string, AlgorithmResult>,
              );
              const blob = new Blob([json], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = "algorithm-lab-results.json";
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(url);
            }}
            className="px-4 py-2 bg-slate-800 border border-slate-700 text-slate-300 rounded-md hover:bg-slate-700 text-sm flex items-center gap-2"
          >
            <Download className="w-4 h-4" /> Export JSON
          </button>
          <button
            onClick={() => {
              const csv = exportResultsToCSV(
                results as Record<string, AlgorithmResult>,
              );
              const blob = new Blob([csv], { type: "text/csv" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = "algorithm-lab-results.csv";
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(url);
            }}
            className="px-4 py-2 bg-slate-800 border border-slate-700 text-slate-300 rounded-md hover:bg-slate-700 text-sm flex items-center gap-2"
          >
            <FileText className="w-4 h-4" /> Export CSV
          </button>
        </div>
      </div>

      {/* Configuration panel */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Configuration</h3>
          <div className="space-y-3">
            <div>
              <label className="text-xs text-slate-400 block mb-1">Quota</label>
              <input
                type="number"
                value={config.quota}
                onChange={(e) =>
                  setConfig({ ...config, quota: parseInt(e.target.value) || 1 })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Window (seconds)</label>
              <input
                type="number"
                value={config.windowSeconds}
                onChange={(e) =>
                  setConfig({
                    ...config,
                    windowSeconds: parseInt(e.target.value) || 1,
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Request Cost</label>
              <input
                type="number"
                value={config.cost}
                onChange={(e) =>
                  setConfig({ ...config, cost: parseInt(e.target.value) || 1 })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Burst Capacity</label>
              <input
                type="number"
                value={config.burstCapacity}
                onChange={(e) =>
                  setConfig({
                    ...config,
                    burstCapacity: parseInt(e.target.value) || 1,
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Refill Rate (tokens/sec)</label>
              <input
                type="number"
                step="0.1"
                value={config.refillRate}
                onChange={(e) =>
                  setConfig({
                    ...config,
                    refillRate: parseFloat(e.target.value) || 0.1,
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Traffic Pattern</h3>
          <div className="space-y-3">
            <div>
              <label className="text-xs text-slate-400 block mb-1">Duration (seconds)</label>
              <input
                type="number"
                value={trafficPattern.duration}
                onChange={(e) =>
                  setTrafficPattern({
                    ...trafficPattern,
                    duration: parseInt(e.target.value) || 1,
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Rate (req/sec)</label>
              <input
                type="number"
                step="0.1"
                value={trafficPattern.rate}
                onChange={(e) =>
                  setTrafficPattern({
                    ...trafficPattern,
                    rate: parseFloat(e.target.value) || 0.1,
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Pattern</label>
              <select
                value={trafficPattern.pattern}
                onChange={(e) =>
                  setTrafficPattern({
                    ...trafficPattern,
                    pattern: e.target.value as TrafficPatternConfig["pattern"],
                  })
                }
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              >
                <option value="steady">Steady</option>
                <option value="burst">Burst</option>
                <option value="spike">Spike</option>
                <option value="irregular">Irregular</option>
              </select>
            </div>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-col justify-between">
          <div>
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Controls</h3>
            <div className="flex gap-2">
              <button
                onClick={togglePlay}
                disabled={currentStep >= totalSteps}
                className={`flex-1 py-2 px-4 rounded-md text-sm font-medium transition-colors ${
                  isPlaying
                    ? "bg-red-600 hover:bg-red-500 text-white"
                    : currentStep >= totalSteps
                    ? "bg-slate-700 text-slate-500"
                    : "bg-blue-600 hover:bg-blue-500 text-white"
                }`}
              >
                {isPlaying ? (
                  <><Pause className="w-4 h-4 mr-2" /> Pause</>
                ) : currentStep >= totalSteps ? (
                  "Complete"
                ) : (
                  <><Play className="w-4 h-4 mr-2" /> Play</>
                )}
              </button>
              <button
                onClick={stepForward}
                disabled={currentStep >= totalSteps || isPlaying}
                className="px-4 py-2 rounded-md text-sm font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors disabled:opacity-50"
              >
                <SkipForward className="w-4 h-4 mr-2" /> Step
              </button>
              <button
                onClick={resetSimulation}
                className="px-4 py-2 rounded-md text-sm font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
              >
                <RefreshCw className="w-4 h-4 mr-2" /> Reset
              </button>
            </div>
            <div className="mt-3">
              <label className="text-xs text-slate-400 block mb-1">Speed</label>
              <select
                value={String(speed)}
                onChange={handleSpeedChange}
                className="w-full px-2 py-1 bg-slate-800 border border-slate-700 rounded text-slate-100 text-sm focus:outline-none focus:border-blue-500"
              >
                {SPEED_OPTIONS.map((s) => (
                  <option key={s} value={String(s)}>
                    {s}×
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="mt-4 pt-4 border-t border-slate-800">
            <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
              <span>Step</span>
              <span>{currentStep} / {totalSteps}</span>
            </div>
            <div className="w-full bg-slate-800 rounded-full h-2">
              <div
                className="bg-blue-500 h-2 rounded-full transition-all duration-300"
                style={{
                  width: `${totalSteps > 0 ? (currentStep / totalSteps) * 100 : 0}%`,
                }}
              ></div>
            </div>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Live Stats</h3>
          <div className="space-y-2">
            <div className="flex justify-between">
              <span className="text-slate-400">Total Allowed</span>
              <span className="text-green-400 font-mono">{currentTotalAllowed}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Total Blocked</span>
              <span className="text-red-400 font-mono">{currentTotalBlocked}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Block Rate</span>
              <span className="text-slate-300 font-mono">
                {currentTotalAllowed + currentTotalBlocked > 0
                  ? ((currentTotalBlocked / (currentTotalAllowed + currentTotalBlocked)) * 100).toFixed(1) + "%"
                  : "0%"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Algorithm visualizations side by side */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {algoNames.map((name) => {
          const result = results[name];
          const info = ALGORITHM_INFO[name];
          const events = getEventsUpToStep(result);
          const chartData = getChartData(result);
          const latest = events[events.length - 1];

          return (
            <div key={name} className="bg-slate-900 border border-slate-800 rounded-lg flex flex-col h-full">
              <div className="p-4 border-b border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="text-lg">{info.icon}</span>
                  <h3 className="font-bold text-slate-100">{info.name}</h3>
                  {result.events.some((e) => !e.allowed) && (
                    <span className="px-2 py-0.5 rounded text-xs bg-red-500/10 text-red-400 border border-red-500/20">
                      Blocking
                    </span>
                  )}
                </div>
                <StatusChip value={latest?.allowed ?? true} />
              </div>

              <div className="flex-1 p-4">
                {/* Chart */}
                <div className="h-48 mb-4">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={chartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" vertical={false} />
                      <XAxis dataKey="t" axisLine={false} tick={{ fontSize: 10, fill: "#6b7280" }} />
                      <YAxis axisLine={false} tick={{ fontSize: 10, fill: "#6b7280" }} />
                      <Tooltip content={<AlgorithmChartTooltip />} />
                      <Legend />
                      <Line
                        type="monotone"
                        dataKey="remaining"
                        stroke={info.color}
                        strokeWidth={2}
                        dot={false}
                        name="Remaining Quota"
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>

                {/* Latest state */}
                <div className="grid grid-cols-2 gap-2 mb-3">
                  <div className="bg-slate-800/50 p-2 rounded">
                    <div className="text-xs text-slate-400">Remaining</div>
                    <div className="text-sm font-mono text-slate-100">
                      {latest?.remaining?.toFixed(0) ?? result.config.quota}
                    </div>
                  </div>
                  <div className="bg-slate-800/50 p-2 rounded">
                    <div className="text-xs text-slate-400">Reset After</div>
                    <div className="text-sm font-mono text-slate-100">
                      {latest?.resetAfter?.toFixed(1) ?? 0}s
                    </div>
                  </div>
                </div>

                {/* Explanation */}
                <div className="bg-slate-800/30 rounded p-3 mb-3">
                  <div className="text-xs text-slate-400 font-medium mb-1">How it works</div>
                  <div className="text-xs text-slate-300 leading-relaxed">
                    {info.howItWorks}
                  </div>
                </div>

                {/* Recent events list */}
                <div className="flex-1 overflow-y-auto">
                  <div className="text-xs text-slate-400 font-medium mb-2">Recent Events</div>
                  <div className="space-y-1">
                    {events.slice(-6).map((e) => (
                      <div
                        key={e.requestId}
                        className={`flex items-center justify-between p-1.5 rounded text-xs border border-transparent ${
                          e.allowed ? "bg-green-500/5 border-green-500/10" : "bg-red-500/5 border-red-500/10"
                        }`}
                      >
                        <div className="flex items-center gap-1">
                          <span className="text-slate-500">{e.t.toFixed(1)}s</span>
                          <span className={`text-[10px] font-mono ${
                            e.allowed ? "text-green-400" : "text-red-400"
                          }`}>
                            {e.allowed ? "✓" : "✗"}
                          </span>
                        </div>
                        <span className="text-slate-300 truncate max-w-[120px]">
                          {e.details}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Algorithm explanations */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-6 mt-6">
        <h3 className="text-sm font-bold text-slate-400 uppercase tracking-wider mb-4">Algorithm Comparison</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {Object.values(ALGORITHM_INFO).map((info) => (
            <div key={info.name} className="p-4 bg-slate-800/50 rounded border border-slate-800/50">
              <div className="flex items-center gap-2 mb-2">
                <span className="text-lg">{info.icon}</span>
                <span className="font-bold text-slate-100">{info.name}</span>
              </div>
              <p className="text-xs text-slate-400 mb-3">{info.description}</p>
              <div className="text-[10px] text-slate-500 leading-relaxed">
                {info.howItWorks}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function StatusChip({ value }: { value: boolean }) {
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-medium ${
      value
        ? "bg-green-500/10 text-green-400 border border-green-500/20"
        : "bg-red-500/10 text-red-400 border border-red-500/20"
    }`}>
      {value ? "Allowed" : "Blocked"}
    </span>
  );
}

function AlgorithmChartTooltip({ active, payload }: { active: boolean; payload: any[] }) {
  if (active && payload && payload.length) {
    const data = payload[0].payload;
    return (
      <div className="bg-slate-800 border border-slate-700 p-2 rounded">
        <div className="text-xs text-slate-400">t = {data.t.toFixed(1)}s</div>
        <div className="text-sm text-slate-100 font-mono">
          Remaining: {data.remaining.toFixed(0)}
        </div>
        <div className="text-xs text-slate-400 mt-1">
          {data.allowed ? "Allowed" : "Blocked"}
        </div>
      </div>
    );
  }
  return null;
}

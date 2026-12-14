"""TypeScript implementations of the three rate-limiting algorithms.

These mirror the Python implementations in backend/algorithms/ so the
Algorithm Lab can run deterministic, side-by-side simulations entirely in
the browser without network latency.
"""

// ---------------------------------------------------------------------------
// Shared types
// ---------------------------------------------------------------------------

export type AlgorithmName = "fixed_window" | "sliding_window" | "token_bucket";

export interface AlgorithmConfig {
  quota: number;              // max requests per window
  windowSeconds: number;      // window size in seconds
  cost?: number;              // cost per request (default 1)
  burstCapacity?: number;     // token bucket: max tokens (defaults to quota)
  refillRate?: number;        // token bucket: tokens per second (defaults to quota/window)
}

export interface SimulationEvent {
  t: number;                  // simulation time (seconds)
  requestId: string;          // unique id for this request
  allowed: boolean;           // was the request allowed?
  remaining: number;          // remaining quota after decision
  resetAfter: number;         // seconds until quota resets / full refill
  retryAfter?: number;        // seconds to wait if rejected
  tokens?: number;            // token bucket: tokens after decision
  windowStart?: number;       // fixed/sliding: window start time
  windowEnd?: number;         // fixed/sliding: window end time
  count?: number;             // fixed/sliding: requests in current window
  details: string;            // human-readable explanation
}

export interface AlgorithmResult {
  name: AlgorithmName;
  config: AlgorithmConfig;
  events: SimulationEvent[];
  allowedCount: number;
  blockedCount: number;
  finalState: Record<string, any>;
}

// ---------------------------------------------------------------------------
// Fixed Window
// ---------------------------------------------------------------------------

export function simulateFixedWindow(
  config: AlgorithmConfig,
  requestTimes: number[],
): AlgorithmResult {
  const quota = config.quota;
  const window = config.windowSeconds;
  const cost = config.cost ?? 1;
  const events: SimulationEvent[] = [];
  let windowStart = 0;
  let count = 0;

  for (let i = 0; i < requestTimes.length; i++) {
    const t = requestTimes[i];

    // Reset window if we've moved past the current window boundary
    if (t >= windowStart + window) {
      windowStart = Math.floor(t / window) * window;
      count = 0;
    }

    const allowed = count + cost <= quota;
    if (allowed) {
      count += cost;
    }

    const remaining = Math.max(0, quota - count);
    const resetAfter = Math.max(0, windowStart + window - t);

    events.push({
      t,
      requestId: `req-${i + 1}`,
      allowed,
      remaining,
      resetAfter,
      retryAfter: allowed ? undefined : resetAfter,
      windowStart,
      windowEnd: windowStart + window,
      count,
      details: allowed
        ? `Allowed (${count}/${quota} in window [${windowStart}, ${windowStart + window}))`
        : `Blocked (${count}/${quota} in window, retry after ${resetAfter.toFixed(1)}s)`,
    });
  }

  return {
    name: "fixed_window",
    config,
    events,
    allowedCount: events.filter((e) => e.allowed).length,
    blockedCount: events.filter((e) => !e.allowed).length,
    finalState: { windowStart, count },
  };
}

// ---------------------------------------------------------------------------
// Sliding Window Log
// ---------------------------------------------------------------------------

export function simulateSlidingWindow(
  config: AlgorithmConfig,
  requestTimes: number[],
): AlgorithmResult {
  const quota = config.quota;
  const window = config.windowSeconds;
  const cost = config.cost ?? 1;
  const events: SimulationEvent[] = [];
  const timestamps: number[] = []; // request timestamps in current window

  for (let i = 0; i < requestTimes.length; i++) {
    const t = requestTimes[i];

    // Remove timestamps outside the sliding window
    const windowStart = t - window;
    while (timestamps.length > 0 && timestamps[0] <= windowStart) {
      timestamps.shift();
    }

    const currentCount = timestamps.reduce((sum, ts) => {
      // Each request in the window costs 1 (sliding window log tracks requests, not weighted cost simply)
      return sum + 1;
    }, 0);

    const allowed = currentCount + cost <= quota;
    if (allowed) {
      timestamps.push(t);
    }

    const remaining = Math.max(0, quota - currentCount - (allowed ? cost : 0));
    const earliestInWindow = timestamps.length > 0 ? timestamps[0] : t;
    const resetAfter = Math.max(0, earliestInWindow + window - t);

    events.push({
      t,
      requestId: `req-${i + 1}`,
      allowed,
      remaining,
      resetAfter,
      retryAfter: allowed ? undefined : resetAfter,
      windowStart: t - window,
      windowEnd: t,
      count: timestamps.length,
      details: allowed
        ? `Allowed (${timestamps.length}/${quota} in sliding window)`
        : `Blocked (${timestamps.length}/${quota} in sliding window, retry after ${resetAfter.toFixed(1)}s)`,
    });
  }

  return {
    name: "sliding_window",
    config,
    events,
    allowedCount: events.filter((e) => e.allowed).length,
    blockedCount: events.filter((e) => !e.allowed).length,
    finalState: { windowStart: timestamps.length > 0 ? timestamps[0] - window : 0, count: timestamps.length },
  };
}

// ---------------------------------------------------------------------------
// Token Bucket
// ---------------------------------------------------------------------------

export function simulateTokenBucket(
  config: AlgorithmConfig,
  requestTimes: number[],
): AlgorithmResult {
  const quota = config.quota;
  const burstCapacity = config.burstCapacity ?? quota;
  const refillRate = config.refillRate ?? quota / config.windowSeconds; // tokens per second
  const cost = config.cost ?? 1;
  const events: SimulationEvent[] = [];

  let tokens = burstCapacity; // start full
  let lastRefillTime = requestTimes[0] ?? 0;

  for (let i = 0; i < requestTimes.length; i++) {
    const t = requestTimes[i];

    // Refill tokens based on elapsed time
    const elapsed = t - lastRefillTime;
    tokens = Math.min(burstCapacity, tokens + elapsed * refillRate);
    lastRefillTime = t;

    const allowed = tokens >= cost;
    if (allowed) {
      tokens -= cost;
    }

    const remaining = Math.floor(tokens);
    const resetAfter = allowed ? 0 : (cost - tokens) / refillRate;

    events.push({
      t,
      requestId: `req-${i + 1}`,
      allowed,
      remaining,
      resetAfter: Math.max(0, resetAfter),
      retryAfter: allowed ? undefined : Math.max(0, resetAfter),
      tokens,
      details: allowed
        ? `Allowed (${tokens.toFixed(1)}/${burstCapacity} tokens)`
        : `Blocked (${tokens.toFixed(1)}/${burstCapacity} tokens, need ${cost}, retry after ${resetAfter.toFixed(1)}s)`,
    });
  }

  return {
    name: "token_bucket",
    config,
    events,
    allowedCount: events.filter((e) => e.allowed).length,
    blockedCount: events.filter((e) => !e.allowed).length,
    finalState: { tokens, lastRefillTime },
  };
}

// ---------------------------------------------------------------------------
// Run all three algorithms side-by-side
// ---------------------------------------------------------------------------

export function simulateAll(
  config: AlgorithmConfig,
  requestTimes: number[],
): Record<AlgorithmName, AlgorithmResult> {
  return {
    fixed_window: simulateFixedWindow(config, requestTimes),
    sliding_window: simulateSlidingWindow(config, requestTimes),
    token_bucket: simulateTokenBucket(config, requestTimes),
  };
}

// ---------------------------------------------------------------------------
// Generate synthetic request traffic
// ---------------------------------------------------------------------------

export interface TrafficPatternConfig {
  duration: number;      // total simulation duration (seconds)
  rate: number;          // average requests per second
  pattern: "steady" | "burst" | "spike" | "irregular";
  seed?: number;
}

export function generateTraffic(config: TrafficPatternConfig): number[] {
  const { duration, rate, pattern, seed } = config;
  const rng = seed !== undefined ? seededRandom(seed) : Math.random;
  const times: number[] = [];

  if (pattern === "steady") {
    let t = 0;
    while (t < duration) {
      t += 1.0 / rate;
      if (t < duration) times.push(t);
    }
  } else if (pattern === "burst") {
    // High rate for first 20% of duration, then low
    const burstDuration = duration * 0.2;
    const burstRate = rate * 5;
    let t = 0;
    while (t < burstDuration) {
      t += 1.0 / burstRate;
      if (t < burstDuration) times.push(t);
    }
    let lowT = burstDuration;
    const lowRate = rate * 0.2;
    while (lowT < duration) {
      lowT += 1.0 / lowRate;
      if (lowT < duration) times.push(lowT);
    }
  } else if (pattern === "spike") {
    // Periodic spikes
    const spikeInterval = duration / 5;
    for (let s = 0; s < 5; s++) {
      const spikeStart = s * spikeInterval;
      const spikeEnd = spikeStart + duration * 0.1;
      let t = spikeStart;
      while (t < spikeEnd && t < duration) {
        t += 1.0 / (rate * 10);
        if (t < duration) times.push(t);
      }
      // Gap between spikes
      t = spikeEnd;
      while (t < spikeStart + spikeInterval && t < duration) {
        t += 1.0 / (rate * 0.1);
        if (t < duration && t > spikeEnd) times.push(t);
      }
    }
  } else {
    // irregular: random intervals
    let t = 0;
    while (t < duration) {
      t += rng() * (3.0 / rate);
      if (t < duration) times.push(t);
    }
  }

  return times.sort((a, b) => a - b);
}

function seededRandom(seed: number): () => number {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

// ---------------------------------------------------------------------------
// Export helpers
// ---------------------------------------------------------------------------

export function exportResultsToCSV(results: Record<AlgorithmName, AlgorithmResult>): string {
  const lines: string[] = [];
  lines.push("algorithm,request_id,time,allowed,remaining,reset_after,retry_after,details");

  for (const [name, result] of Object.entries(results)) {
    for (const event of result.events) {
      lines.push(
        `${name},${event.requestId},${event.t.toFixed(3)},${event.allowed},${event.remaining},${event.resetAfter.toFixed(3)},${event.retryAfter?.toFixed(3) ?? ""},"${event.details.replace(/"/g, '""')}"`,
      );
    }
  }

  return lines.join("\n");
}

export function exportResultsToJSON(results: Record<AlgorithmName, AlgorithmResult>): string {
  return JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      results: Object.entries(results).map(([name, result]) => ({
        algorithm: name,
        config: result.config,
        summary: {
          allowedCount: result.allowedCount,
          blockedCount: result.blockedCount,
          totalRequests: result.events.length,
        },
        finalState: result.finalState,
        events: result.events,
      })),
    },
    null,
    2,
  );
}

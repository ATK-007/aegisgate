"""AegisGate SOC Frontend - API service layer (fetch-based client)."""

import type {
  ApiResponse,
  ApiErrorResponse,
  PaginatedResponse,
  User,
  RegisterRequest,
  LoginRequest,
  TokenResponse,
  ApiKey,
  ApiKeyCreateRequest,
  ApiKeyPlaintextResponse,
  RateLimitPolicy,
  PolicyCreateRequest,
  SecurityEvent,
  ThreatOverview,
  ClientProfile,
  BlockClientRequest,
  ClientListItem,
  AdaptiveConfig,
  SimulatePolicyRequest,
  PolicySimulationResult,
  SimulationComparison,
  Alert,
  HealthStatus,
  TrafficMetric,
} from "@/types/api";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api/v1";

// ---------------------------------------------------------------------------
// Auth token helpers
// ---------------------------------------------------------------------------

function getToken(): string | null {
  if (typeof document === "undefined") return null;
  return document.cookie
    .split("; ")
    .find((row) => row.startsWith("access_token="))
    ?.split("=")[1] ?? null;
}

function getRefreshToken(): string | null {
  if (typeof document === "undefined") return null;
  return document.cookie
    .split("; ")
    .find((row) => row.startsWith("refresh_token="))
    ?.split("=")[1] ?? null;
}

// ---------------------------------------------------------------------------
// Request helper
// ---------------------------------------------------------------------------

async function request<T>(
  input: string,
  init: RequestInit = {}
): Promise<T> {
  const url = input.startsWith("http") ? input : `${API_BASE}${input}`;
  const token = getToken();

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string>),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const response = await fetch(url, {
    ...init,
    headers,
    credentials: "include",
  });

  if (!response.ok) {
    const errorBody = (await response.json().catch(() => ({}))) as ApiErrorResponse;
    throw new Error(
      errorBody.error?.message ?? `Request failed with status ${response.status}`
    );
  }

  return (await response.json()) as T;
}

// ---------------------------------------------------------------------------
// Auth service
// ---------------------------------------------------------------------------

export const authService = {
  register: (data: RegisterRequest) =>
    request<TokenResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  login: (data: LoginRequest) =>
    request<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  refresh: () =>
    request<TokenResponse>("/auth/refresh", {
      method: "POST",
      headers: {
        "X-Refresh-Token": getRefreshToken() ?? "",
      },
    }),

  me: () => request<User>("/auth/me"),

  logout: () => request<{ message: string }>("/auth/logout", { method: "POST" }),
};

// ---------------------------------------------------------------------------
// API Keys service
// ---------------------------------------------------------------------------

export const apiKeysService = {
  list: (limit = 20, offset = 0) =>
    request<PaginatedResponse<ApiKey>>(
      `/api-keys?limit=${limit}&offset=${offset}`
    ),

  create: (data: ApiKeyCreateRequest) =>
    request<ApiKeyPlaintextResponse>("/api-keys", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  revoke: (keyId: string) =>
    request<{ revoked: boolean; key_id: string }>(`/api-keys/${keyId}`, {
      method: "DELETE",
    }),
};

// ---------------------------------------------------------------------------
// Policies service
// ---------------------------------------------------------------------------

export const policiesService = {
  list: (limit = 20, offset = 0) =>
    request<PaginatedResponse<RateLimitPolicy>>(
      `/policies?limit=${limit}&offset=${offset}`
    ),

  create: (data: PolicyCreateRequest) =>
    request<RateLimitPolicy>("/policies", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  update: (policyId: string, data: Partial<PolicyCreateRequest>) =>
    request<RateLimitPolicy>(`/policies/${policyId}`, {
      method: "PATCH",
      body: JSON.stringify(data),
    }),

  rollback: (policyId: string) =>
    request<RateLimitPolicy>(`/policies/${policyId}/rollback`, {
      method: "POST",
    }),
};

// ---------------------------------------------------------------------------
// Dashboard / Overview service
// ---------------------------------------------------------------------------

export const dashboardService = {
  overview: () => request<ThreatOverview>("/dashboard/overview"),
  health: () => request<HealthStatus>("/health/ready"),
};

// ---------------------------------------------------------------------------
// Traffic service
// ---------------------------------------------------------------------------

export const trafficService = {
  live: (limit = 100) => request<TrafficMetric[]>(`/traffic/live?limit=${limit}`),
};

// ---------------------------------------------------------------------------
// Threats service
// ---------------------------------------------------------------------------

export const threatsService = {
  list: (params?: {
    severity?: string;
    event_type?: string;
    endpoint?: string;
    limit?: number;
    offset?: number;
  }) => {
    const search = new URLSearchParams();
    if (params?.severity) search.set("severity", params.severity);
    if (params?.event_type) search.set("event_type", params.event_type);
    if (params?.endpoint) search.set("endpoint", params.endpoint);
    if (params?.limit) search.set("limit", String(params.limit));
    if (params?.offset) search.set("offset", String(params.offset));
    return request<PaginatedResponse<SecurityEvent>>(`/threats/events?${search}`);
  },

  incidents: (limit = 20, offset = 0) =>
    request<PaginatedResponse<SecurityEvent>>(
      `/threats/incidents?limit=${limit}&offset=${offset}`
    ),
};

// ---------------------------------------------------------------------------
// Clients service
// ---------------------------------------------------------------------------

export const clientsService = {
  list: (limit = 20, offset = 0, minRisk?: number) => {
    const search = new URLSearchParams();
    search.set("limit", String(limit));
    search.set("offset", String(offset));
    if (minRisk !== undefined) search.set("min_risk", String(minRisk));
    return request<PaginatedResponse<ClientListItem>>(`/clients?${search}`);
  },

  block: (clientId: string, data: BlockClientRequest) =>
    request<{ blocked: boolean; client_id: string; reason: string; expires_at: string }>(
      `/clients/${clientId}/block`,
      { method: "POST", body: JSON.stringify(data) }
    ),

  unblock: (clientId: string) =>
    request<{ unblocked: boolean; client_id: string }>(
      `/clients/${clientId}/unblock`,
      { method: "POST" }
    ),
};

// ---------------------------------------------------------------------------
// Alerts service
// ---------------------------------------------------------------------------

export const alertsService = {
  list: (limit = 20, offset = 0) =>
    request<PaginatedResponse<Alert>>(`/alerts?limit=${limit}&offset=${offset}`),

  create: (data: Partial<Alert>) =>
    request<Alert>("/alerts", { method: "POST", body: JSON.stringify(data) }),

  acknowledge: (alertId: string) =>
    request<{ acknowledged: boolean; alert_id: string }>(
      `/alerts/${alertId}/acknowledge`,
      { method: "POST" }
    ),
};

// ---------------------------------------------------------------------------
// Audit logs service
// ---------------------------------------------------------------------------

export const auditService = {
  list: (limit = 50, offset = 0) =>
    request<PaginatedResponse<any>>(
      `/audit-logs?limit=${limit}&offset=${offset}`
    ),
};

// ---------------------------------------------------------------------------
// Reports service
// ---------------------------------------------------------------------------

export const reportsService = {
  export: (format: "pdf" | "csv") =>
    request(`/reports/export?format=${format}`, { method: "GET" }),
};

// ---------------------------------------------------------------------------
// Simulator service
// ---------------------------------------------------------------------------

export const simulatorService = {
  run: (data: SimulatePolicyRequest) =>
    request<PolicySimulationResult>("/simulator/run", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  compare: (data: {
    current_policy_id: string;
    proposed_policy_id: string;
    proposed_quota: number;
    proposed_window_seconds: number;
    proposed_algorithm: string;
    proposed_burst_capacity?: number;
    proposed_cost: number;
    traffic: SimulatedTrafficSample[];
    risk_score_by_client?: Record<string, number>;
    use_adaptive?: boolean;
  }) =>
    request<SimulationComparison>("/simulator/compare", {
      method: "POST",
      body: JSON.stringify(data),
    }),
};

// ---------------------------------------------------------------------------
// Adaptive service
// ---------------------------------------------------------------------------

export const adaptiveService = {
  config: () => request<AdaptiveConfig>("/adaptive/config"),
  updateConfig: (config: Partial<AdaptiveConfig>) =>
    request<{ updated: boolean }>("/adaptive/config", {
      method: "POST",
      body: JSON.stringify(config),
    }),

  multiplier: (clientId: string) =>
    request<{ client_id: string; multiplier: number; last_adjusted_at: number | null }>(
      `/adaptive/multiplier/${clientId}`
    ),

  status: () =>
    request<{
      enabled: boolean;
      client_count: number;
      config: AdaptiveConfig;
      multipliers: Record<string, number>;
    }>("/adaptive/status"),

  toggleShadowMode: (policyId: string, shadowMode: boolean) =>
    request<{
      policy_id: string;
      shadow_mode: boolean;
      updated: boolean;
    }>(`/policies/${policyId}/shadow-mode`, {
      method: "POST",
      body: JSON.stringify({ shadow_mode }),
    }),
};

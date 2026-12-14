"""AegisGate SOC Frontend - TypeScript API types matching backend contracts."""

// Shared base types
export interface ApiResponse<T> {
  status: "ok";
  request_id: string;
  data: T;
  meta: {
    timestamp: string;
    extra?: Record<string, any>;
  };
}

export interface ErrorDetail {
  code: string;
  message: string;
  details?: Record<string, any>;
}

export interface ApiErrorResponse {
  status: "error";
  request_id: string;
  error: ErrorDetail;
  meta: {
    timestamp: string;
  };
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

// Auth types
export interface User {
  id: string;
  email: string;
  full_name: string;
  organization_slug: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export interface RegisterRequest {
  email: string;
  full_name: string;
  password: string;
  organization_slug?: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

// API Key types
export interface ApiKey {
  id: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  custom_quota?: number;
  custom_window_seconds?: number;
  expires_at?: string | null;
  revoked_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
  is_active: boolean;
}

export interface ApiKeyCreateRequest {
  name: string;
  custom_quota?: number;
  custom_window_seconds?: number;
  expires_at?: string;
}

export interface ApiKeyPlaintextResponse extends ApiKey {
  key: string;
}

// Policy types
export interface RateLimitPolicy {
  id: string;
  name: string;
  scope_type: string;
  scope_target?: string | null;
  algorithm: string;
  quota: number;
  window_seconds: number;
  burst_capacity?: number | null;
  refill_rate?: number | null;
  request_weight: number;
  priority: number;
  shadow_mode: boolean;
  is_active: boolean;
  current_version: number;
  created_at: string;
  updated_at: string;
}

export interface PolicyCreateRequest {
  name: string;
  scope_type: string;
  scope_target?: string;
  algorithm: string;
  quota: number;
  window_seconds: number;
  burst_capacity?: number;
  refill_rate?: number;
  request_weight?: number;
  priority?: number;
  shadow_mode?: boolean;
}

// Threat / Security Event types
export interface SecurityEvent {
  id: string;
  organization_id: string;
  client_profile_id?: string | null;
  request_id: string;
  endpoint: string;
  method: string;
  event_type: string;
  severity: string;
  risk_score: number;
  mitigation_action: string;
  explanation: string;
  details: Record<string, any>;
  occurred_at: string;
}

export interface ThreatOverview {
  total_clients: number;
  blocked_clients: number;
  high_risk_clients: number;
  events_last_24h: number;
  critical_events_last_24h: number;
  top_threat_types: Array<{ name: string; count: number }>;
  recent_events: SecurityEvent[];
}

// Client types
export interface ClientProfile {
  id: string;
  identifier_hash: string;
  identifier_type: string;
  fingerprint_level: string;
  current_risk_score: number;
  adaptive_multiplier: number;
  is_allowlisted: boolean;
  last_seen_at: string;
  created_at: string;
  is_blocked?: boolean;
}

export interface BlockClientRequest {
  reason: string;
  duration_seconds: number;
}

// Adaptive / Simulator types
export interface AdaptiveConfig {
  enabled: boolean;
  min_multiplier: number;
  max_multiplier: number;
  risk_threshold_low: number;
  risk_threshold_high: number;
  cooldown_seconds: number;
  damping_factor: number;
  risk_decay_factor: number;
}

export interface SimulatedTrafficSample {
  client_id: string;
  path: string;
  method: string;
  timestamp: number;
  tenant_id?: string;
  user_id?: string | null;
  api_key_id?: string | null;
  is_sensitive?: boolean;
}

export interface SimulatePolicyRequest {
  policy_id: string;
  quota: number;
  window_seconds: number;
  algorithm: string;
  burst_capacity?: number;
  cost: number;
  traffic: SimulatedTrafficSample[];
  risk_score_by_client?: Record<string, number>;
  use_adaptive?: boolean;
}

export interface PolicySimulationResult {
  policy_id: string;
  policy_name: string;
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  block_rate: number;
  avg_remaining: number;
}

export interface SimulationComparison {
  current: PolicySimulationResult;
  proposed: PolicySimulationResult;
  delta_blocked: number;
  delta_block_rate: number;
  recommendation: "deploy" | "caution" | "abort";
}

// Alert types
export interface Alert {
  id: string;
  name: string;
  trigger_type: string;
  min_severity: string;
  destination_type: string;
  destination_target: string;
  cooldown_seconds: number;
  is_enabled: boolean;
  created_at: string;
}

// Health types
export interface HealthStatus {
  service: string;
  status: string;
  environment: string;
  version: string;
  uptime_seconds: number;
  checks: Record<string, string>;
}

// Traffic types
export interface TrafficMetric {
  id: string;
  organization_id: string;
  bucket_start: string;
  endpoint: string;
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
}

export interface ClientListItem extends ClientProfile {
  is_blocked: boolean;
}

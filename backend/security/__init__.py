"""Authentication, fingerprinting, threat detection, risk scoring, and adaptive control."""

from backend.security.adaptive_limiter import (
    AdaptiveConfig,
    AdaptiveLimiter,
    AdaptiveMultiplierResult,
)
from backend.security.anomaly_detection import IsolationForestDetector
from backend.security.anomaly_detection import is_available as is_if_available
from backend.security.audit_verifier import AuditVerificationResult, AuditVerifier
from backend.security.auth_service import ApiKeyService, AuthService
from backend.security.block_manager import BlockManager
from backend.security.fingerprint import (
    compute_fingerprint,
    compute_fingerprint_from_request,
    extract_client_ip,
)
from backend.security.jwt import (
    create_access_token,
    create_refresh_token,
    decode_token,
    extract_bearer_token,
)
from backend.security.password import hash_password, require_password_strength, verify_password
from backend.security.policy_approval import PolicyApprovalManager
from backend.security.rbac import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_READONLY,
    get_user_permissions,
    has_permission,
    user_has_role,
    user_has_role_or_higher,
)
from backend.security.risk_scorer import RiskScorer, RiskScoreResult
from backend.security.threat_detector import ThreatDetector, ThreatSignal
from backend.security.threat_service import ThreatEvaluationResult, ThreatService

__all__ = [
    "AuthService",
    "ApiKeyService",
    "BlockManager",
    "AdaptiveConfig",
    "AdaptiveLimiter",
    "AdaptiveMultiplierResult",
    "IsolationForestDetector",
    "is_if_available",
    "AuditVerifier",
    "AuditVerificationResult",
    "PolicyApprovalManager",
    "compute_fingerprint",
    "compute_fingerprint_from_request",
    "extract_client_ip",
    "create_access_token",
    "create_refresh_token",
    "decode_token",
    "extract_bearer_token",
    "hash_password",
    "verify_password",
    "require_password_strength",
    "ROLE_ADMIN",
    "ROLE_ANALYST",
    "ROLE_READONLY",
    "get_user_permissions",
    "has_permission",
    "user_has_role",
    "user_has_role_or_higher",
    "RiskScorer",
    "RiskScoreResult",
    "ThreatDetector",
    "ThreatSignal",
    "ThreatService",
    "ThreatEvaluationResult",
]

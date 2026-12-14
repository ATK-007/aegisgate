"""Optional Isolation Forest anomaly detection module (Step 13).

Provides unsupervised anomaly detection for API traffic patterns using
scikit-learn's Isolation Forest. This is an optional enterprise module that
complements the rule-based threat detector (Step 8) by identifying
statistical outliers in request behavior.

Requires scikit-learn and numpy (listed in requirements.txt as optional).
Gracefully degrades if dependencies are not installed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger(__name__)

_ISOLATION_FOREST_AVAILABLE: Optional[bool] = None


def is_available() -> bool:
    """Return True if scikit-learn and numpy are installed."""
    global _ISOLATION_FOREST_AVAILABLE
    if _ISOLATION_FOREST_AVAILABLE is None:
        try:
            import numpy  # noqa: F401
            from sklearn.ensemble import IsolationForest  # noqa: F401
            _ISOLATION_FOREST_AVAILABLE = True
        except ImportError:
            _ISOLATION_FOREST_AVAILABLE = False
            logger.info(
                "Isolation Forest module unavailable: install scikit-learn and numpy"
            )
    return _ISOLATION_FOREST_AVAILABLE


@dataclass
class AnomalyResult:
    """Result of anomaly detection on a traffic sample."""

    is_anomaly: bool
    anomaly_score: float  # Lower = more anomalous
    features: dict[str, float]


@dataclass
class IsolationForestConfig:
    """Configuration for the Isolation Forest detector."""

    contamination: float = 0.1  # Expected proportion of anomalies
    n_estimators: int = 100
    max_samples: str = "auto"
    random_state: int = 42


class IsolationForestDetector:
    """Unsupervised anomaly detector for API traffic patterns.

    Trains on historical traffic features and scores new requests for
    anomalous behavior. Features extracted per client per time window:
    - request_count
    - unique_endpoints
    - avg_latency_ms
    - error_rate
    - unique_user_agents
    - off_hours_ratio
    """

    def __init__(self, config: Optional[IsolationForestConfig] = None) -> None:
        if not is_available():
            raise ImportError(
                "Isolation Forest requires scikit-learn and numpy. "
                "Install with: pip install scikit-learn numpy"
            )

        self._config = config or IsolationForestConfig()
        self._model: Optional[Any] = None
        self._feature_names: list[str] = []
        self._is_trained = False

    # ------------------------------------------------------------------
    # Feature extraction
    # ------------------------------------------------------------------
    @staticmethod
    def extract_features(events: list[dict[str, Any]]) -> dict[str, float]:
        """Extract numerical features from a list of traffic events.

        Each event dict should contain: endpoint, latency_ms, status_code,
        user_agent, timestamp, is_off_hours.
        """
        if not events:
            return {
                "request_count": 0.0,
                "unique_endpoints": 0.0,
                "avg_latency_ms": 0.0,
                "error_rate": 0.0,
                "unique_user_agents": 0.0,
                "off_hours_ratio": 0.0,
            }

        n = len(events)
        endpoints = {e.get("endpoint", "") for e in events}
        user_agents = {e.get("user_agent", "") for e in events}

        latencies = [e.get("latency_ms", 0) for e in events if e.get("latency_ms") is not None]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0.0

        errors = sum(1 for e in events if e.get("status_code", 200) >= 400)
        error_rate = errors / n if n > 0 else 0.0

        off_hours = sum(1 for e in events if e.get("is_off_hours", False))
        off_hours_ratio = off_hours / n if n > 0 else 0.0

        return {
            "request_count": float(n),
            "unique_endpoints": float(len(endpoints)),
            "avg_latency_ms": avg_latency,
            "error_rate": error_rate,
            "unique_user_agents": float(len(user_agents)),
            "off_hours_ratio": off_hours_ratio,
        }

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def train(self, feature_vectors: list[dict[str, float]]) -> dict[str, Any]:
        """Train the Isolation Forest on historical feature vectors.

        Returns training metadata.
        """
        import numpy as np
        from sklearn.ensemble import IsolationForest

        if not feature_vectors:
            raise ValueError("Cannot train on empty feature vectors")

        self._feature_names = sorted(feature_vectors[0].keys())
        x = np.array(
            [[fv[name] for name in self._feature_names] for fv in feature_vectors],
            dtype=float,
        )

        self._model = IsolationForest(
            contamination=self._config.contamination,
            n_estimators=self._config.n_estimators,
            max_samples=self._config.max_samples,
            random_state=self._config.random_state,
        )
        self._model.fit(x)
        self._is_trained = True

        # Compute training anomaly scores for reference
        scores = self._model.score_samples(x)
        return {
            "n_samples": len(feature_vectors),
            "n_features": len(self._feature_names),
            "feature_names": self._feature_names,
            "contamination": self._config.contamination,
            "mean_anomaly_score": float(scores.mean()),
            "min_anomaly_score": float(scores.min()),
        }

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------
    def detect(self, features: dict[str, float]) -> AnomalyResult:
        """Detect whether a feature vector represents anomalous traffic.

        Returns an AnomalyResult with is_anomaly and anomaly_score.
        """
        if not self._is_trained or self._model is None:
            raise RuntimeError("Isolation Forest model not trained. Call train() first.")

        import numpy as np

        x = np.array([[features[name] for name in self._feature_names]], dtype=float)
        prediction = self._model.predict(x)[0]  # 1 = normal, -1 = anomaly
        score = self._model.score_samples(x)[0]  # Lower = more anomalous

        return AnomalyResult(
            is_anomaly=prediction == -1,
            anomaly_score=float(score),
            features=features,
        )

    @property
    def is_trained(self) -> bool:
        """Return True if the model has been trained."""
        return self._is_trained

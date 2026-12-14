#!/usr/bin/env bash
"""
Comprehensive test runner for AegisGate Step 14 (Security, Load, and E2E Testing).

Runs:
  - Pytest unit tests
  - Pytest integration tests
  - Pytest security tests
  - Pytest performance/load tests
  - Bandit SAST scan
  - pip-audit dependency scan
  - OWASP ZAP scan (if target is running)

Usage:
    ./scripts/run_step14_tests.sh [--target http://localhost:8000]

Exit codes:
    0 - All tests passed
    1 - Some tests failed
"""

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="${1:-http://localhost:8000}"
VENV="${PROJECT_ROOT}/.venv"

EXIT_CODE=0

echo "========================================="
echo "AegisGate Step 14 Test Runner"
echo "========================================="
echo ""

# ---------------------------------------------------------------------------
# Activate virtual environment
# ---------------------------------------------------------------------------
if [ -f "${VENV}/bin/activate" ]; then
    # shellcheck source=/dev/null
    source "${VENV}/bin/activate"
    echo "[+] Virtual environment activated: ${VENV}"
else
    echo "[!] Virtual environment not found at ${VENV}"
    exit 1
fi
echo ""

# ---------------------------------------------------------------------------
# 1. Pytest unit tests
# ---------------------------------------------------------------------------
echo "[1/6] Running Pytest unit tests..."
pytest tests/unit -v --tb=short || UNIT_EXIT=$?
UNIT_EXIT=${UNIT_EXIT:-0}
if [ "${UNIT_EXIT}" -ne 0 ]; then
    echo "  [!] Unit tests failed (exit code: ${UNIT_EXIT})"
    EXIT_CODE=1
else
    echo "  [+] Unit tests passed"
fi
echo ""

# ---------------------------------------------------------------------------
# 2. Pytest integration tests
# ---------------------------------------------------------------------------
echo "[2/6] Running Pytest integration tests..."
pytest tests/integration -v --tb=short || INTEGRATION_EXIT=$?
INTEGRATION_EXIT=${INTEGRATION_EXIT:-0}
if [ "${INTEGRATION_EXIT}" -ne 0 ]; then
    echo "  [!] Integration tests failed (exit code: ${INTEGRATION_EXIT})"
    EXIT_CODE=1
else
    echo "  [+] Integration tests passed"
fi
echo ""

# ---------------------------------------------------------------------------
# 3. Pytest security tests
# ---------------------------------------------------------------------------
echo "[3/6] Running Pytest security tests..."
pytest tests/security -v --tb=short || SECURITY_EXIT=$?
SECURITY_EXIT=${SECURITY_EXIT:-0}
if [ "${SECURITY_EXIT}" -ne 0 ]; then
    echo "  [!] Security tests failed (exit code: ${SECURITY_EXIT})"
    EXIT_CODE=1
else
    echo "  [+] Security tests passed"
fi
echo ""

# ---------------------------------------------------------------------------
# 4. Pytest performance/load tests
# ---------------------------------------------------------------------------
echo "[4/6] Running Pytest performance/load tests..."
pytest tests/performance -v --tb=short || PERF_EXIT=$?
PERF_EXIT=${PERF_EXIT:-0}
if [ "${PERF_EXIT}" -ne 0 ]; then
    echo "  [!] Performance tests failed (exit code: ${PERF_EXIT})"
    EXIT_CODE=1
else
    echo "  [+] Performance tests passed"
fi
echo ""

# ---------------------------------------------------------------------------
# 5. Bandit SAST scan
# ---------------------------------------------------------------------------
echo "[5/6] Running Bandit SAST scan..."
if command -v bandit &>/dev/null; then
    bandit -c "${PROJECT_ROOT}/.bandit" -r "${PROJECT_ROOT}/backend" \
        --format json --out "${PROJECT_ROOT}/bandit_report.json" \
        || BANDIT_EXIT=$?
    BANDIT_EXIT=${BANDIT_EXIT:-0}
    if [ "${BANDIT_EXIT}" -ne 0 ]; then
        echo "  [!] Bandit found issues (exit code: ${BANDIT_EXIT})"
        EXIT_CODE=1
    else
        echo "  [+] Bandit scan passed"
    fi
else
    echo "  [!] Bandit not installed. Skipping."
fi
echo ""

# ---------------------------------------------------------------------------
# 6. pip-audit dependency scan
# ---------------------------------------------------------------------------
echo "[6/6] Running pip-audit dependency scan..."
if command -v pip-audit &>/dev/null; then
    pip-audit --format json --out "${PROJECT_ROOT}/pip_audit_report.json" \
        || PIP_AUDIT_EXIT=$?
    PIP_AUDIT_EXIT=${PIP_AUDIT_EXIT:-0}
    if [ "${PIP_AUDIT_EXIT}" -ne 0 ]; then
        echo "  [!] pip-audit found vulnerabilities (exit code: ${PIP_AUDIT_EXIT})"
        EXIT_CODE=1
    else
        echo "  [+] pip-audit scan passed"
    fi
else
    echo "  [!] pip-audit not installed. Skipping."
fi
echo ""

# ---------------------------------------------------------------------------
# OWASP ZAP scan (optional - requires running target)
# ---------------------------------------------------------------------------
echo "OWASP ZAP scan (optional)..."
if command -v docker &>/dev/null; then
    if curl -s -o /dev/null -w "%{http_code}" "${TARGET}/health/live" 2>/dev/null | grep -q "200"; then
        echo "  Target ${TARGET} is reachable. Running ZAP baseline scan..."
        docker run --rm \
            -v "${PROJECT_ROOT}/tests/security:/zap/wrk/:rw" \
            -t owasp/zap2docker-stable \
            zap-baseline.py \
            -t "${TARGET}" \
            -r zap_report.html \
            -J || ZAP_EXIT=$?
        ZAP_EXIT=${ZAP_EXIT:-0}
        if [ "${ZAP_EXIT}" -ne 0 ]; then
            echo "  [!] ZAP scan found issues (exit code: ${ZAP_EXIT})"
            EXIT_CODE=1
        else
            echo "  [+] ZAP scan passed"
        fi
    else
        echo "  Target ${TARGET} not reachable. Skipping ZAP scan."
        echo "    Start the backend first to enable ZAP scanning."
    fi
else
    echo "  Docker not installed. Skipping ZAP scan."
fi
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "========================================="
if [ "${EXIT_CODE}" -eq 0 ]; then
    echo "Step 14 Test Suite PASSED"
else
    echo "Step 14 Test Suite FAILED"
fi
echo "========================================="

exit "${EXIT_CODE}"

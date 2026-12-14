#!/usr/bin/env bash
"""
Security scan script for AegisGate.

Runs all security scanning tools:
  - Bandit (SAST - static application security testing)
  - pip-audit (dependency vulnerability scanning)
  - Secret scanning (custom patterns)
  - OWASP ZAP (baseline scan against running instance)

Usage:
    ./scripts/security_scan.sh [--target http://localhost:8000]

Exit codes:
    0 - All scans passed (no issues found)
    1 - Security issues found
    2 - Scan tool error
"""

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET="${1:-http://localhost:8000}"
EXIT_CODE=0

echo "========================================="
echo "AegisGate Security Scan"
echo "========================================="
echo "Target: ${TARGET}"
echo "Project: ${PROJECT_ROOT}"
echo ""

# ---------------------------------------------------------------------------
# 1. Bandit SAST scan
# ---------------------------------------------------------------------------
echo "[1/4] Running Bandit SAST scan..."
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
    echo "  [!] Bandit not installed. Install with: pip install bandit"
    EXIT_CODE=1
fi
echo ""

# ---------------------------------------------------------------------------
# 2. pip-audit dependency scanning
# ---------------------------------------------------------------------------
echo "[2/4] Running pip-audit dependency scan..."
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
    echo "  [!] pip-audit not installed. Install with: pip install pip-audit"
    EXIT_CODE=1
fi
echo ""

# ---------------------------------------------------------------------------
# 3. Secret scanning
# ---------------------------------------------------------------------------
echo "[3/4] Running secret scanning..."
SECRET_PATTERNS=(
    "sk_live_[0-9a-zA-Z]{24,}"
    "sk_test_[0-9a-zA-Z]{24,}"
    "AKIA[0-9A-Z]{16}"
    "github_pat_[0-9a-zA-Z_]{20,}"
    "glpat-[0-9a-zA-Z_-]{20,}"
)
SECRET_FOUND=0
for pattern in "${SECRET_PATTERNS[@]}"; do
    if grep -rE "${pattern}" "${PROJECT_ROOT}/backend" "${PROJECT_ROOT}/tests" \
            --include="*.py" 2>/dev/null | grep -v ".venv" | grep -v "__pycache__"; then
        echo "  [!] Potential secret found matching: ${pattern}"
        SECRET_FOUND=1
    fi
done
if [ "${SECRET_FOUND}" -ne 0 ]; then
    echo "  [!] Potential secrets found in codebase"
    EXIT_CODE=1
else
    echo "  [+] No secrets found"
fi
echo ""

# ---------------------------------------------------------------------------
# 4. OWASP ZAP scan (if target is running)
# ---------------------------------------------------------------------------
echo "[4/4] Running OWASP ZAP baseline scan..."
if command -v docker &>/dev/null; then
    # Check if target is reachable
    if curl -s -o /dev/null -w "%{http_code}" "${TARGET}/health/live" 2>/dev/null | grep -q "200"; then
        docker run --rm \
            -v "${PROJECT_ROOT}/tests/security:/zap/wrk/:rw" \
            -t owasp/zap2docker-stable \
            zap-baseline.py \
            -t "${TARGET}" \
            -g /zap/wrk/zap_gen.conf \
            -r zap_report.html \
            -J -x /zap/wrk/zap_report.xml \
            || ZAP_EXIT=$?
        ZAP_EXIT=${ZAP_EXIT:-0}
        if [ "${ZAP_EXIT}" -ne 0 ]; then
            echo "  [!] ZAP scan found issues (exit code: ${ZAP_EXIT})"
            EXIT_CODE=1
        else
            echo "  [+] ZAP scan passed"
        fi
    else
        echo "  [!] Target ${TARGET} not reachable. Skipping ZAP scan."
        echo "    Start the backend first: ./scripts/run_backend.sh"
    fi
else
    echo "  [!] Docker not installed. Skipping ZAP scan."
fi
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "========================================="
if [ "${EXIT_CODE}" -eq 0 ]; then
    echo "Security scan PASSED - No issues found"
else
    echo "Security scan FAILED - Issues found (see above)"
fi
echo "========================================="

exit "${EXIT_CODE}"

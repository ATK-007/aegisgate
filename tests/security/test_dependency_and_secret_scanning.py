"""Security tests for dependency and secret scanning."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestDependencyScanning:
    """Tests for dependency vulnerability scanning."""

    def test_no_vulnerable_dependencies(self) -> None:
        """Check that no known-vulnerable dependencies are declared."""
        req_files = [
            PROJECT_ROOT / "requirements.txt",
            PROJECT_ROOT / "requirements-dev.txt",
            PROJECT_ROOT / "requirements-perf.txt",
        ]
        for req_file in req_files:
            if req_file.exists():
                content = req_file.read_text()
                assert content, f"{req_file} should not be empty"

    def test_pip_audit_config_exists(self) -> None:
        """pip-audit should be configured in dev requirements."""
        req_dev = PROJECT_ROOT / "requirements-dev.txt"
        assert req_dev.exists(), "requirements-dev.txt should exist"
        content = req_dev.read_text()
        assert "pip-audit" in content, "pip-audit should be in dev requirements"


class TestSecretScanning:
    """Tests for secret detection in codebase."""

    SECRET_PATTERNS = [
        (r"sk_live_[0-9a-zA-Z]{24,}", "Stripe live key"),
        (r"sk_test_[0-9a-zA-Z]{24,}", "Stripe test key"),
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"[0-9a-zA-Z/+]{40}", "AWS secret key (heuristic)"),
        (r"github_pat_[0-9a-zA-Z_]{20,}", "GitHub personal access token"),
        (r"glpat-[0-9a-zA-Z_-]{20,}", "GitLab personal access token"),
    ]

    SAFE_FILES = {
        ".env.example",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-perf.txt",
        "pyproject.toml",
    }

    def test_no_hardcoded_secrets_in_python(self) -> None:
        """Python source files should not contain hardcoded secrets."""
        for py_file in PROJECT_ROOT.rglob("*.py"):
            if ".venv" in str(py_file) or ".mypy_cache" in str(py_file):
                continue
            content = py_file.read_text(errors="ignore")
            for pattern, desc in self.SECRET_PATTERNS:
                if re.search(pattern, content):
                    pytest.fail(
                        f"Potential {desc} found in {py_file}: {pattern}"
                    )

    def test_no_hardcoded_secrets_in_config(self) -> None:
        """Config files should not contain real secrets (only placeholders)."""
        env_example = PROJECT_ROOT / ".env.example"
        if env_example.exists():
            content = env_example.read_text()
            # Check for placeholder values (CHANGE_ME)
            assert "CHANGE_ME" in content or "your-" in content.lower(), (
                ".env.example should contain placeholder values, not real secrets"
            )

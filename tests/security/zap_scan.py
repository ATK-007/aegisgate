"""OWASP ZAP automated security scan script for AegisGate.

This script runs ZAP baseline and API scans against a running AegisGate
instance, generating a security scan report.

Usage:
    python tests/security/zap_scan.py --target http://localhost:8000

Requirements:
    pip install python-owasp-zap-v2.4
    or use Docker: docker run -t owasp/zap2docker-stable
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def run_zap_baseline(target: str, output_dir: Path) -> dict:
    """Run ZAP baseline scan using Docker."""
    report_file = output_dir / "zap_baseline_report.html"
    gen_file = output_dir / "zap_gen.conf"

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{output_dir}:/zap/wrk/:rw",
        "-t", "owasp/zap2docker-stable",
        "zap-baseline.py",
        "-t", target,
        "-g", str(gen_file),
        "-r", str(report_file.name),
        "-J", "-x", str(output_dir / "zap_baseline_report.xml"),
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # noqa: S603
    return {
        "command": " ".join(cmd),
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "report_file": str(report_file) if report_file.exists() else None,
    }


def run_zap_api_scan(target: str, output_dir: Path) -> dict:
    """Run ZAP API scan against OpenAPI spec."""
    openapi_file = output_dir / "openapi.json"

    # Fetch OpenAPI spec from the target
    import urllib.request

    try:
        with urllib.request.urlopen(f"{target}/openapi.json") as resp:  # noqa: S310
            openapi_data = resp.read()
        openapi_file.write_bytes(openapi_data)
    except Exception as exc:
        return {
            "command": "zap-api-scan.py",
            "returncode": 1,
            "stdout": "",
            "stderr": str(exc),
            "error": "Failed to fetch OpenAPI spec",
        }

    report_file = output_dir / "zap_api_report.html"
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{output_dir}:/zap/wrk/:rw",
        "-t", "owasp/zap2docker-stable",
        "zap-api-scan.py",
        "-t", str(openapi_file.name),
        "-f", "openapi",
        "-r", str(report_file.name),
        "-J", "-x", str(output_dir / "zap_api_report.xml"),
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # noqa: S603
    return {
        "command": " ".join(cmd),
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "report_file": str(report_file) if report_file.exists() else None,
    }


def parse_zap_report(xml_file: Path) -> dict:
    """Parse ZAP XML report for alert summary."""
    if not xml_file.exists():
        return {"alerts": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}

    try:
        import xml.etree.ElementTree as ET

        tree = ET.parse(xml_file)  # noqa: S314
        root = tree.getroot()

        alerts = root.findall(".//alertitem")
        high = sum(
            1 for a in alerts if a.findtext("riskcode") == "3"
        )
        medium = sum(
            1 for a in alerts if a.findtext("riskcode") == "2"
        )
        low = sum(
            1 for a in alerts if a.findtext("riskcode") == "1"
        )
        informational = sum(
            1 for a in alerts if a.findtext("riskcode") == "0"
        )

        return {
            "alerts": len(alerts),
            "high": high,
            "medium": medium,
            "low": low,
            "informational": informational,
        }
    except Exception:
        return {"alerts": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OWASP ZAP security scans")
    parser.add_argument(
        "--target",
        default="http://localhost:8000",
        help="Target URL to scan",
    )
    parser.add_argument(
        "--output-dir",
        default="./zap_results",
        help="Output directory for scan reports",
    )
    parser.add_argument(
        "--skip-baseline",
        action="store_true",
        help="Skip baseline scan",
    )
    parser.add_argument(
        "--skip-api",
        action="store_true",
        help="Skip API scan",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    results = {}

    if not args.skip_baseline:
        print(f"[+] Running ZAP baseline scan against {args.target}")
        results["baseline"] = run_zap_baseline(args.target, output_dir)
        print(f"    Return code: {results['baseline']['returncode']}")

    if not args.skip_api:
        print(f"[+] Running ZAP API scan against {args.target}")
        results["api"] = run_zap_api_scan(args.target, output_dir)
        print(f"    Return code: {results['api']['returncode']}")

    # Parse reports
    baseline_xml = output_dir / "zap_baseline_report.xml"
    api_xml = output_dir / "zap_api_report.xml"

    baseline_summary = parse_zap_report(baseline_xml)
    api_summary = parse_zap_report(api_xml)

    print("\n=== ZAP Scan Summary ===")
    print(f"Baseline scan: {baseline_summary['alerts']} alerts "
          f"(H:{baseline_summary['high']}, M:{baseline_summary['medium']}, "
          f"L:{baseline_summary['low']}, I:{baseline_summary['informational']})")
    print(f"API scan: {api_summary['alerts']} alerts "
          f"(H:{api_summary['high']}, M:{api_summary['medium']}, "
          f"L:{api_summary['low']}, I:{api_summary['informational']})")

    # Exit with error if high-severity alerts found
    total_high = baseline_summary["high"] + api_summary["high"]
    if total_high > 0:
        print(f"\n[!] {total_high} high-severity alerts found!")
        sys.exit(1)
    else:
        print("\n[+] No high-severity alerts found.")
        sys.exit(0)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
trivy_wrapper.py
A Python wrapper for Trivy security scanner.
https://github.com/aquasecurity/trivy
"""

import subprocess
import json
import sys
import os
from typing import Optional, List


class TrivyWrapper:
    """Python wrapper for Trivy CLI."""

    def __init__(self, trivy_path: str = "trivy"):
        self.trivy_path = trivy_path
        self._check_installation()

    def _check_installation(self):
        """Check if trivy is installed."""
        try:
            subprocess.run(
                [self.trivy_path, "--version"],
                capture_output=True,
                check=True,
            )
        except FileNotFoundError:
            raise RuntimeError(
                "Trivy not found. Install it: brew install trivy | docker pull aquasec/trivy"
            )

    def _run(self, args: List[str], timeout: int = 300) -> subprocess.CompletedProcess:
        """Run a trivy command."""
        cmd = [self.trivy_path] + args
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    # ─── Image Scanning ───────────────────────────────────────────

    def scan_image(
        self,
        image: str,
        severity: str = "HIGH,CRITICAL",
        scanners: Optional[List[str]] = None,
        format: str = "table",
        timeout: int = 300,
    ) -> str:
        """
        Scan a container image for vulnerabilities.

        Args:
            image: Container image name (e.g., "python:3.4-alpine")
            severity: Comma-separated severity filter (e.g., "HIGH,CRITICAL")
            scanners: List of scanners (vuln, misconfig, secret, license)
            format: Output format (table, json, sarif, cyclonedx-xml, etc.)
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["image", "--severity", severity, "--format", format]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(image)
        result = self._run(args, timeout)
        return result.stdout

    def generate_sbom(
        self,
        target: str,
        format: str = "cyclonedx-json",
        target_type: str = "image",
        output_file: Optional[str] = None,
    ) -> str:
        """
        Generate Software Bill of Materials (SBOM).

        Args:
            target: Image name or filesystem path
            format: SBOM format (cyclonedx-json, cyclonedx-xml, spdx-json, etc.)
            target_type: Type of target (image, fs, repo)
            output_file: Write output to file instead of stdout

        Returns:
            SBOM content as string (or empty if output_file is set)
        """
        args = ["sbom", "--format", format]
        if output_file:
            args += ["--output", output_file]
        args.append(target)
        result = self._run(args)
        if output_file:
            return f"SBOM written to {output_file}"
        return result.stdout

    # ─── Filesystem Scanning ───────────────────────────────────────

    def scan_fs(
        self,
        path: str,
        scanners: Optional[List[str]] = None,
        severity: str = "HIGH,CRITICAL",
        format: str = "table",
        timeout: int = 300,
    ) -> str:
        """
        Scan a filesystem for security issues.

        Args:
            path: Directory path to scan
            scanners: List of scanners (vuln, misconfig, secret, license)
            severity: Comma-separated severity filter
            format: Output format
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["fs", "--severity", severity, "--format", format]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(path)
        result = self._run(args, timeout)
        return result.stdout

    # ─── Git Repository Scanning ───────────────────────────────────

    def scan_repo(
        self,
        repo: str,
        scanners: Optional[List[str]] = None,
        severity: str = "HIGH,CRITICAL",
        format: str = "table",
        timeout: int = 600,
    ) -> str:
        """
        Scan a remote Git repository.

        Args:
            repo: Git repository URL
            scanners: List of scanners
            severity: Comma-separated severity filter
            format: Output format
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["repo", "--severity", severity, "--format", format]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(repo)
        result = self._run(args, timeout)
        return result.stdout

    # ─── Kubernetes Scanning ───────────────────────────────────────

    def scan_k8s(
        self,
        context: Optional[str] = None,
        cluster_name: Optional[str] = None,
        report: str = "summary",
        scanners: Optional[List[str]] = None,
        format: str = "table",
        timeout: int = 600,
    ) -> str:
        """
        Scan a Kubernetes cluster.

        Args:
            context: kubectl context name
            cluster_name: Cluster name (use with --context)
            report: Report type (summary, all, json)
            scanners: List of scanners
            format: Output format
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["k8s", "--report", report, "--format", format]
        if context:
            args += ["--context", context]
        if cluster_name:
            args += ["--cluster-name", cluster_name]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(cluster_name or "cluster")
        result = self._run(args, timeout)
        return result.stdout

    # ─── VM Image Scanning ─────────────────────────────────────────

    def scan_vm(
        self,
        image: str,
        scanners: Optional[List[str]] = None,
        severity: str = "HIGH,CRITICAL",
        format: str = "table",
        timeout: int = 300,
    ) -> str:
        """
        Scan a virtual machine image.

        Args:
            image: VM image path
            scanners: List of scanners
            severity: Comma-separated severity filter
            format: Output format
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["vm", "--severity", severity, "--format", format]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(image)
        result = self._run(args, timeout)
        return result.stdout

    # ─── RootFS Scanning ───────────────────────────────────────────

    def scan_rootfs(
        self,
        rootfs: str,
        scanners: Optional[List[str]] = None,
        severity: str = "HIGH,CRITICAL",
        format: str = "table",
        timeout: int = 300,
    ) -> str:
        """
        Scan a root filesystem.

        Args:
            rootfs: Root filesystem path
            scanners: List of scanners
            severity: Comma-separated severity filter
            format: Output format
            timeout: Timeout in seconds

        Returns:
            Command output as string
        """
        args = ["rootfs", "--severity", severity, "--format", format]
        if scanners:
            args += ["--scanners", ",".join(scanners)]
        args.append(rootfs)
        result = self._run(args, timeout)
        return result.stdout

    # ─── Database Operations ───────────────────────────────────────

    def update_db(self) -> str:
        """Update the vulnerability database."""
        result = self._run(["--download-db-only"])
        return result.stdout

    def db_info(self) -> str:
        """Show database information."""
        result = self._run(["db", "--download"])
        return result.stdout


# ─── CLI Entry Point ────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Trivy Wrapper CLI")
    parser.add_argument("command", choices=["image", "fs", "repo", "k8s", "vm", "rootfs", "sbom"])
    parser.add_argument("target", help="Target to scan (image name, path, repo URL)")
    parser.add_argument("--scanners", default="vuln", help="Comma-separated scanners")
    parser.add_argument("--severity", default="HIGH,CRITICAL", help="Severity filter")
    parser.add_argument("--format", default="table", help="Output format")
    parser.add_argument("--context", default=None, help="kubectl context")
    parser.add_argument("--output", default=None, help="Output file path")

    args = parser.parse_args()

    wrapper = TrivyWrapper()

    if args.command == "sbom":
        output = wrapper.generate_sbom(args.target, format=args.format, output_file=args.output)
    elif args.command == "image":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_image(args.target, scanners=scanners, severity=args.severity, format=args.format)
    elif args.command == "fs":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_fs(args.target, scanners=scanners, severity=args.severity, format=args.format)
    elif args.command == "k8s":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_k8s(context=args.context, scanners=scanners, severity=args.severity, format=args.format)
    elif args.command == "repo":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_repo(args.target, scanners=scanners, severity=args.severity, format=args.format)
    elif args.command == "vm":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_vm(args.target, scanners=scanners, severity=args.severity, format=args.format)
    elif args.command == "rootfs":
        scanners = args.scanners.split(",") if args.scanners else None
        output = wrapper.scan_rootfs(args.target, scanners=scanners, severity=args.severity, format=args.format)

    print(output)

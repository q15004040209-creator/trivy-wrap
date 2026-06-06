#!/usr/bin/env bash
# demo.sh — Trivy Wrapper Demo Script
# Usage: ./demo.sh <command> <target> [options]
#
# Commands:
#   image   Scan container image  (e.g., ./demo.sh image python:3.4-alpine)
#   fs      Scan filesystem       (e.g., ./demo.sh fs ./myproject/)
#   repo    Scan Git repository   (e.g., ./demo.sh repo https://github.com/aquasecurity/trivy)
#   k8s     Scan Kubernetes       (e.g., ./demo.sh k8s cluster)
#   vm      Scan VM image         (e.g., ./demo.sh vm disk.qcow2)
#   sbom    Generate SBOM         (e.g., ./demo.sh sbom ubuntu:22.04)
#   help    Show this help message

set -e

TRIVY="${TRIVY:-trivy}"
SEVERITY="${SEVERITY:-HIGH,CRITICAL}"
FORMAT="${FORMAT:-table}"
SCANNERS="${SCANNERS:-vuln,secret,misconfig}"

usage() {
    head -20 "$0" | grep "^#"
    echo ""
    echo "Environment variables:"
    echo "  TRIVY      Path to trivy binary (default: trivy)"
    echo "  SEVERITY   Severity filter (default: HIGH,CRITICAL)"
    echo "  FORMAT     Output format (default: table)"
    echo "  SCANNERS   Comma-separated scanners (default: vuln,secret,misconfig)"
    exit 1
}

check_trivy() {
    if ! command -v "$TRIVY" &>/dev/null; then
        echo "Error: Trivy not found at '$TRIVY'"
        echo "Install: brew install trivy  |  docker run aquasec/trivy"
        exit 1
    fi
}

cmd_image() {
    local image="$1"
    echo "==> Scanning image: $image"
    $TRIVY image --severity "$SEVERITY" --scanners "$SCANNERS" --format "$FORMAT" "$image"
}

cmd_fs() {
    local path="$1"
    echo "==> Scanning filesystem: $path"
    $TRIVY fs --severity "$SEVERITY" --scanners "$SCANNERS" --format "$FORMAT" "$path"
}

cmd_repo() {
    local repo="$1"
    echo "==> Scanning repository: $repo"
    $TRIVY repo --severity "$SEVERITY" --scanners "$SCANNERS" --format "$FORMAT" "$repo"
}

cmd_k8s() {
    local context="${1:-}"
    echo "==> Scanning Kubernetes cluster"
    local args=("k8s" "--report" "summary" "--format" "$FORMAT")
    [[ -n "$context" ]] && args+=("--context" "$context")
    $TRIVY "${args[@]}"
}

cmd_vm() {
    local image="$1"
    echo "==> Scanning VM image: $image"
    $TRIVY vm --severity "$SEVERITY" --scanners "$SCANNERS" --format "$FORMAT" "$image"
}

cmd_sbom() {
    local target="$1"
    local output="${2:-}"
    echo "==> Generating SBOM for: $target"
    local args=("image" "--format" "cyclonedx-json")
    [[ -n "$output" ]] && args+=("--output" "$output")
    args+=("$target")
    $TRIVY sbom "${args[@]}"
    [[ -z "$output" ]] && echo "(SBOM printed above, use --output to save to file)"
}

COMMAND="${1:-}"
TARGET="${2:-}"

case "$COMMAND" in
    image)    check_trivy; cmd_image "$TARGET" ;;
    fs)       check_trivy; cmd_fs "$TARGET" ;;
    repo)     check_trivy; cmd_repo "$TARGET" ;;
    k8s)      check_trivy; cmd_k8s "$TARGET" ;;
    vm)       check_trivy; cmd_vm "$TARGET" ;;
    sbom)     check_trivy; cmd_sbom "$TARGET" "${3:-}" ;;
    help|--help|-h) usage ;;
    *) echo "Unknown command: $COMMAND"; usage ;;
esac

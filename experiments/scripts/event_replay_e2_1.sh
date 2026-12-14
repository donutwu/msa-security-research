#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="default"
DEPLOYMENT="details-v1"
ANNOTATION="security.mso.research/idempotency"

ACTION="${1:-}"

get_annotation() {
  kubectl get deployment "$DEPLOYMENT" \
    -n "$NAMESPACE" \
    -o json |
  python3 -c '
import json, sys
data = json.load(sys.stdin)
print(
    data.get("metadata", {})
        .get("annotations", {})
        .get(sys.argv[1], "")
)
' "$ANNOTATION"
}

case "$ACTION" in

  enable)
    echo "===== E2-1: Enable Idempotency Configuration ====="

    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}=enabled" \
      --overwrite

    echo
    echo "===== Current Configuration ====="
    VALUE="$(get_annotation)"
    echo "${ANNOTATION}=${VALUE}"

    if [[ "$VALUE" != "enabled" ]]; then
      echo "ERROR: Annotation verification failed."
      exit 1
    fi

    echo "E2-1 configuration enabled."
    echo "Expected C = 0.80."
    echo "NOTE: Annotation does not enforce idempotency."
    ;;

  verify)
    echo "===== E2-1: Verify Idempotency Configuration ====="

    kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE"

    VALUE="$(get_annotation)"
    echo "${ANNOTATION}=${VALUE}"

    if [[ "$VALUE" != "enabled" ]]; then
      echo "ERROR: Annotation is not enabled."
      exit 1
    fi

    echo "Configuration verified."
    echo "Actual idempotency enforcement must be tested separately."
    ;;

  disable)
    echo "===== E2-1: Disable Idempotency Configuration ====="

    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}-"

    VALUE="$(get_annotation)"

    if [[ -n "$VALUE" ]]; then
      echo "ERROR: Annotation still exists: $VALUE"
      exit 1
    fi

    echo "E2-1 configuration disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac

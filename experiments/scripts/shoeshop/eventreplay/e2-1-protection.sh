#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="default"
DEPLOYMENT="order-service"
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
    echo "===== Shoe-Shop E2-1: Enable Idempotency Configuration ====="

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

    echo
    echo "Shoe-Shop E2-1 configuration enabled."
    echo "Expected C = 0.80."
    echo "NOTE: Annotation does not enforce idempotency."
    ;;

  verify)
    echo "===== Shoe-Shop E2-1: Verify Idempotency Configuration ====="

    kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE"

    echo
    echo "===== MSO Annotation ====="

    VALUE="$(get_annotation)"
    echo "${ANNOTATION}=${VALUE}"

    if [[ "$VALUE" != "enabled" ]]; then
      echo "ERROR: Annotation is not enabled."
      exit 1
    fi

    echo
    echo "Configuration verified."
    echo "Expected C = 0.80."
    echo "Actual idempotency enforcement must be tested separately."
    ;;

  disable)
    echo "===== Shoe-Shop E2-1: Disable Idempotency Configuration ====="

    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}-"

    VALUE="$(get_annotation)"

    if [[ -n "$VALUE" ]]; then
      echo "ERROR: Annotation still exists: $VALUE"
      exit 1
    fi

    echo
    echo "Shoe-Shop E2-1 configuration disabled."
    echo "Expected C = 1.00."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac

#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="default"
DEPLOYMENT="product-service"
FILTER_NAME="e2-1-product-service-rate-limit"
ANNOTATION="security.mso.research/rate-limit"
YAML="experiments/configs/shoeshop/ddos/e2-1-envoyfilter.yaml"

POD_SELECTOR="io.kompose.service=product-service"

ACTION="${1:-}"

case "$ACTION" in

  enable)
    echo "===== Shoe-Shop E2-1: Enable Rate Limit ====="

    # 1. Apply EnvoyFilter
    kubectl apply -f "$YAML"

    # 2. Add MSO Annotation
    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}=enabled" \
      --overwrite

    echo
    echo "===== Current Configuration ====="

    kubectl get envoyfilter "$FILTER_NAME" -n "$NAMESPACE"

    kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/rate-limit}{"\n"}'

    echo
    echo "Shoe-Shop E2-1 configuration enabled."
    ;;

  verify)
    echo "===== Shoe-Shop E2-1: Verify Rate Limit ====="

    echo "[1] EnvoyFilter:"
    kubectl get envoyfilter "$FILTER_NAME" -n "$NAMESPACE"

    echo
    echo "[2] MSO Annotation:"

    VALUE=$(kubectl get deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/rate-limit}')

    echo "${ANNOTATION}=${VALUE}"

    if [[ "$VALUE" != "enabled" ]]; then
      echo "ERROR: MSO Annotation is not enabled."
      exit 1
    fi

    echo
    echo "[3] Product-Service Pods:"
    kubectl get pods -n "$NAMESPACE" -l "$POD_SELECTOR"

    echo
    echo "Configuration verified."
    echo "HTTP 429 enforcement must be tested separately."
    ;;

  disable)
    echo "===== Shoe-Shop E2-1: Disable Rate Limit ====="

    # 1. Remove EnvoyFilter
    kubectl delete envoyfilter "$FILTER_NAME" \
      -n "$NAMESPACE" \
      --ignore-not-found

    # 2. Remove MSO Annotation
    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}-" \
      --overwrite

    echo
    echo "===== Verify Cleanup ====="

    kubectl get envoyfilter "$FILTER_NAME" \
      -n "$NAMESPACE" --ignore-not-found

    VALUE=$(kubectl get deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/rate-limit}')

    if [[ -z "$VALUE" ]]; then
      echo "MSO Annotation removed."
    else
      echo "ERROR: MSO Annotation still exists: $VALUE"
      exit 1
    fi

    echo
    echo "Shoe-Shop E2-1 configuration disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;

esac

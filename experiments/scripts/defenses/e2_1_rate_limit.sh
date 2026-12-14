#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="default"
DEPLOYMENT="productpage-v1"
FILTER_NAME="e2-1-productpage-rate-limit"
ANNOTATION="security.mso.research/rate-limit"
YAML="experiments/configs/bookinfo/ddos/e2-1-envoyfilter.yaml"

ACTION="${1:-}"

case "$ACTION" in

  enable)
    echo "===== E2-1: Enable Rate Limit ====="

    # 1. �����������y EnvoyFilter
    kubectl apply -f "$YAML"

    # 2. �[�J MSO ������ Annotation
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
    echo "E2-1 configuration enabled."
    ;;

  verify)
    echo "===== E2-1: Verify Rate Limit ====="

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
    echo "[3] Productpage Pods:"
    kubectl get pods -n "$NAMESPACE" -l app=productpage

    echo
    echo "Configuration verified."
    echo "HTTP 429 enforcement must be tested separately."
    ;;

  disable)
    echo "===== E2-1: Disable Rate Limit ====="

    # 1. �R�� EnvoyFilter
    kubectl delete envoyfilter "$FILTER_NAME" \
      -n "$NAMESPACE" \
      --ignore-not-found

    # 2. ���� MSO Annotation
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
    echo "E2-1 configuration disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;

esac

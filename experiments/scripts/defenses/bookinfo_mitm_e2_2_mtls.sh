#!/usr/bin/env bash
set -euo pipefail

NS="default"
DEPLOYMENT="productpage-v1"

case "${1:-}" in
  enable)
    # E2-2: �u���� mTLS ���s����
    kubectl annotate deployment "$DEPLOYMENT" -n "$NS" \
      security.mso.research/tls- \
      security.mso.research/mtls=strict \
      --overwrite

    echo "[E2-2] mTLS Annotation enabled"
    ;;

  disable)
    kubectl annotate deployment "$DEPLOYMENT" -n "$NS" \
      security.mso.research/mtls- \
      --overwrite

    echo "[E2-2] mTLS Annotation disabled"
    ;;

  verify)
    kubectl get deployment "$DEPLOYMENT" -n "$NS" \
      -o jsonpath='{.metadata.annotations}{"\n"}'
    ;;

  *)
    echo "Usage: $0 {enable|disable|verify}"
    exit 1
    ;;
esac

#!/usr/bin/env bash
set -euo pipefail

# ============================================
# Shoe-Shop Event Replay E2-2
# Replay Trace ID Protection with EnvoyFilter
# ============================================

NAMESPACE="default"
DEPLOYMENT="order-service"
ENVOYFILTER="order-replay-protection"
ANNOTATION="security.mso.research/replay-id-protection"
ACTION="${1:-}"

get_annotation() {
  kubectl get deployment "$DEPLOYMENT" \
    -n "$NAMESPACE" -o json |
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

get_envoyfilter() {
  kubectl get envoyfilter "$ENVOYFILTER" \
    -n "$NAMESPACE"
}

apply_envoyfilter() {
  cat <<'EOF' | kubectl apply -n default -f -
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: order-replay-protection
  namespace: default
spec:
  workloadSelector:
    labels:
      io.kompose.service: order-service
  configPatches:
    - applyTo: HTTP_FILTER
      match:
        context: SIDECAR_INBOUND
        listener:
          filterChain:
            filter:
              name: envoy.filters.network.http_connection_manager
              subFilter:
                name: envoy.filters.http.router
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.lua
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
            inlineCode: |
              local seen_requests = {}

              function envoy_on_request(handle)
                local trace_id =
                  handle:headers():get("x-b3-traceid")

                if trace_id == nil or trace_id == "" then
                  return
                end

                if seen_requests[trace_id] then
                  handle:respond(
                    { [":status"] = "403" },
                    "Blocked: Duplicate Trace ID"
                  )
                  return
                end

                seen_requests[trace_id] = true
              end
EOF
}

case "$ACTION" in

  enable)
    echo "===== Shoe-Shop E2-2: Enable Protection ====="

    # Avoid mixing E2-1 and E2-2 annotations.
    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "security.mso.research/idempotency-" \
      2>/dev/null || true

    # 1. Deploy EnvoyFilter
    apply_envoyfilter

    # 2. Enable MSO annotation
    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}=enabled" \
      --overwrite

    echo
    echo "===== Verification ====="

    get_envoyfilter

    VALUE="$(get_annotation)"
    echo "Annotation: ${ANNOTATION}=${VALUE}"

    [[ "$VALUE" == "enabled" ]] || {
      echo "ERROR: Annotation not enabled."
      exit 1
    }

    echo
    echo "Shoe-Shop E2-2 protection configured."
    echo "Expected MSO C = 0.80."
    echo "NOTE: Actual HTTP 403 blocking must be tested."
    ;;

  verify)
    echo "===== Shoe-Shop E2-2: Verify Protection ====="

    VALUE="$(get_annotation)"
    echo "Annotation: ${ANNOTATION}=${VALUE}"

    [[ "$VALUE" == "enabled" ]] || {
      echo "ERROR: Annotation not enabled."
      exit 1
    }

    get_envoyfilter

    echo
    echo "===== Order-Service Pods ====="

    kubectl get pods -n "$NAMESPACE" \
      -l io.kompose.service=order-service \
      --show-labels

    echo
    echo "===== Recent Analyzer Results ====="

    kubectl logs deployment/mso-security-analyzer \
      -n "$NAMESPACE" \
      -c analyzer \
      --since=2m 2>/dev/null |
    grep -F '[Event Replay]' |
    grep -F 'Service: order-service' |
    tail -5 || true

    echo
    echo "NOTE: Check that C = 0.80."
    echo "NOTE: Actual blocking requires HTTP testing."
    ;;

  disable)
    echo "===== Shoe-Shop E2-2: Disable Protection ====="

    kubectl delete envoyfilter "$ENVOYFILTER" \
      -n "$NAMESPACE" \
      --ignore-not-found

    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}-" \
      2>/dev/null || true

    echo
    echo "Shoe-Shop E2-2 protection disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac

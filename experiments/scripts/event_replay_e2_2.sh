#!/usr/bin/env bash
set -euo pipefail

# ============================================
# Event Replay E2-2
# Replay ID Protection with EnvoyFilter
# ============================================

NAMESPACE="default"
DEPLOYMENT="details-v1"
ENVOYFILTER="details-replay-protection"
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
  name: details-replay-protection
  namespace: default
spec:
  workloadSelector:
    labels:
      app: details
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
    echo "===== E2-2: Enable Protection ====="

    # 1. Deploy EnvoyFilter
    apply_envoyfilter

    # 2. Enable MSO configuration annotation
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
    echo "E2-2 protection configured."
    echo "Expected MSO C = 0.80"
    ;;

  verify)
    echo "===== E2-2: Verify Protection ====="

    VALUE="$(get_annotation)"
    echo "Annotation: ${ANNOTATION}=${VALUE}"

    [[ "$VALUE" == "enabled" ]] || {
      echo "ERROR: Annotation not enabled."
      exit 1
    }

    get_envoyfilter

    echo
    echo "===== Recent Analyzer Results ====="

    kubectl logs deployment/mso-security-analyzer \
      -n "$NAMESPACE" \
      -c analyzer \
      --since=2m |
    grep 'Event Replay.*Service: details' |
    tail -5 || true

    echo
    echo "NOTE: Check that C = 0.80."
    echo "NOTE: Actual blocking requires HTTP testing."
    ;;

  disable)
    echo "===== E2-2: Disable Protection ====="

    # 1. Remove EnvoyFilter
    kubectl delete envoyfilter "$ENVOYFILTER" \
      -n "$NAMESPACE" \
      --ignore-not-found

    # 2. Remove MSO annotation
    kubectl annotate deployment "$DEPLOYMENT" \
      -n "$NAMESPACE" \
      "${ANNOTATION}-"

    echo
    echo "E2-2 protection disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac

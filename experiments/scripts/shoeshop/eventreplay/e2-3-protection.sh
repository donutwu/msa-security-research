#!/usr/bin/env bash
set -euo pipefail

# ============================================
# Shoe-Shop Event Replay E2-3
# Request TTL Protection
# ============================================

ACTION="${1:-}"

NS="default"
DEPLOY="order-service"
FILTER="order-replay-ttl-protection"
E2_2_FILTER="order-replay-protection"

ANNOTATION="security.mso.research/request-ttl"
TTL=60

usage() {
  echo "Usage: $0 {enable|verify|disable}"
  exit 1
}

check_dependency() {
  command -v kubectl >/dev/null || {
    echo "ERROR: kubectl not found"
    exit 1
  }
}

get_annotation() {
  kubectl get deployment "$DEPLOY" \
    -n "$NS" -o json |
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

enable() {
  echo "======================================"
  echo "Shoe-Shop E2-3: Enable Request TTL"
  echo "======================================"

  # Prevent overlap with E2-2.
  if kubectl get envoyfilter "$E2_2_FILTER" \
      -n "$NS" >/dev/null 2>&1; then
    echo "ERROR: E2-2 EnvoyFilter is still installed."
    echo "Disable E2-2 before enabling E2-3."
    exit 1
  fi

  # Prevent overlap with E2-1 configuration.
  if [[ "$(kubectl get deployment "$DEPLOY" -n "$NS" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/idempotency}')" \
      == "enabled" ]]; then
    echo "ERROR: E2-1 idempotency annotation is still enabled."
    exit 1
  fi

  kubectl apply -n "$NS" -f - <<YAML
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: ${FILTER}
  namespace: ${NS}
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
            local ttl_seconds = ${TTL}

            function envoy_on_request(handle)
              local headers = handle:headers()
              local method = headers:get(":method") or ""
              local path = headers:get(":path") or ""

              -- Protect order creation requests.
              if method ~= "POST" then
                return
              end

              local timestamp =
                headers:get("x-mso-request-timestamp")

              if timestamp == nil or timestamp == "" then
                handle:respond(
                  {[":status"] = "403"},
                  "Blocked: Missing Request Timestamp"
                )
                return
              end

              local request_time = tonumber(timestamp)

              if request_time == nil then
                handle:respond(
                  {[":status"] = "403"},
                  "Blocked: Invalid Request Timestamp"
                )
                return
              end

              -- Envoy server-side timestamp.
              local now = handle:timestamp()

              if now == nil then
                handle:respond(
                  {[":status"] = "503"},
                  "Server Time Unavailable"
                )
                return
              end

              local age = now - request_time

              if age > ttl_seconds or age < -ttl_seconds then
                handle:respond(
                  {[":status"] = "403"},
                  "Blocked: Expired Request"
                )
                return
              end
            end
YAML

  kubectl annotate deployment "$DEPLOY" \
    -n "$NS" \
    "${ANNOTATION}=enabled" \
    --overwrite

  echo
  echo "E2-3 resources applied."
  echo "TTL: ${TTL}s"
  echo "Annotation: ${ANNOTATION}=enabled"
  echo
  echo "IMPORTANT: Verify HTTP behavior before the experiment."
}

verify() {
  echo "======================================"
  echo "Shoe-Shop E2-3: Verify Request TTL"
  echo "======================================"

  kubectl get envoyfilter "$FILTER" -n "$NS"

  VALUE="$(get_annotation)"
  echo "Annotation: ${ANNOTATION}=${VALUE}"

  if [[ "$VALUE" != "enabled" ]]; then
    echo "ERROR: Annotation is not enabled."
    exit 1
  fi

  echo
  echo "E2-2 EnvoyFilter check:"

  if kubectl get envoyfilter "$E2_2_FILTER" \
      -n "$NS" >/dev/null 2>&1; then
    echo "ERROR: E2-2 filter still exists."
    exit 1
  else
    echo "OK: E2-2 filter not installed."
  fi

  echo
  echo "Order-Service Pods:"

  kubectl get pods -n "$NS" \
    -l io.kompose.service=order-service

  echo
  echo "Recent MSO Analyzer Results:"

  kubectl logs deployment/mso-security-analyzer \
    -n "$NS" -c analyzer \
    --since=2m 2>/dev/null |
  grep -F '[Event Replay]' |
  grep -F 'Service: order-service' |
  tail -5 || true

  echo
  echo "NOTE: Confirm C = 0.80."
  echo "NOTE: Test fresh and expired timestamps."
}

disable() {
  echo "======================================"
  echo "Shoe-Shop E2-3: Disable Request TTL"
  echo "======================================"

  kubectl delete envoyfilter "$FILTER" \
    -n "$NS" \
    --ignore-not-found

  kubectl annotate deployment "$DEPLOY" \
    -n "$NS" \
    "${ANNOTATION}-" \
    2>/dev/null || true

  echo
  echo "E2-3 protection disabled."
}

check_dependency

case "$ACTION" in
  enable) enable ;;
  verify) verify ;;
  disable) disable ;;
  *) usage ;;
esac

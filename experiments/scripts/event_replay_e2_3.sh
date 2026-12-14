#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-}"

NS="default"
DEPLOY="details-v1"
FILTER="details-replay-ttl-protection"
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

enable() {
  echo "======================================"
  echo "Enabling E2-3 Request TTL Protection"
  echo "======================================"

  # Prevent overlap with E2-2.
  if kubectl get envoyfilter details-replay-protection \
      -n "$NS" >/dev/null 2>&1; then
    echo "ERROR: E2-2 EnvoyFilter is still installed."
    echo "Run event_replay_e2_2.sh disable first."
    exit 1
  fi

  # EnvoyFilter Lua uses a trusted Envoy-generated request
  # timestamp rather than the client clock.
  kubectl apply -n "$NS" -f - <<YAML
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: ${FILTER}
  namespace: ${NS}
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
            local ttl_seconds = ${TTL}

            function envoy_on_request(handle)
              local headers = handle:headers()
              local path = headers:get(":path") or ""

              -- Only protect Bookinfo details endpoints.
              if not string.match(path, "^/details/") then
                return
              end

              local timestamp =
                headers:get("x-mso-request-timestamp")

              if timestamp == nil then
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

              -- Obtain server-side request time from Envoy.
              local now_text = handle:streamInfo():dynamicMetadata()
                :get("mso.request_time")

              if now_text == nil then
                handle:respond(
                  {[":status"] = "503"},
                  "Request Time Unavailable"
                )
                return
              end

              local now = tonumber(now_text)

              if now == nil then
                handle:respond(
                  {[":status"] = "503"},
                  "Invalid Server Time"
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
        name: envoy.filters.http.header_to_metadata
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config
          request_rules:
          - header: ":path"
            on_header_present:
              metadata_namespace: mso.request_time
              key: request_path
              type: STRING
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
  echo "IMPORTANT: Run verify and HTTP tests before the experiment."
}

verify() {
  echo "======================================"
  echo "E2-3 Request TTL Verification"
  echo "======================================"

  kubectl get envoyfilter "$FILTER" -n "$NS"

  echo
  echo "Deployment Annotation:"

  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o jsonpath='{.metadata.annotations.security\.mso\.research/request-ttl}'

  echo
  echo
  echo "E2-2 filter check:"

  if kubectl get envoyfilter details-replay-protection \
      -n "$NS" >/dev/null 2>&1; then
    echo "WARNING: E2-2 filter still exists."
  else
    echo "OK: E2-2 filter not installed."
  fi

  echo
  echo "MSO Analyzer logs:"

  kubectl logs -n "$NS" \
    -l app=mso-security-analyzer \
    -c analyzer \
    --tail=200 \
    --prefix=true 2>/dev/null |
    grep '\[EventReplay-C\] default/details' |
    tail -5 || true
}

disable() {
  echo "======================================"
  echo "Disabling E2-3 Request TTL Protection"
  echo "======================================"

  kubectl delete envoyfilter "$FILTER" \
    -n "$NS" \
    --ignore-not-found

  kubectl annotate deployment "$DEPLOY" \
    -n "$NS" \
    "${ANNOTATION}-" \
    --overwrite

  echo "E2-3 protection disabled."
}

check_dependency

case "$ACTION" in
  enable) enable ;;
  verify) verify ;;
  disable) disable ;;
  *) usage ;;
esac

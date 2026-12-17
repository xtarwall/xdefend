#!/usr/bin/env bash
# Smoke test for one forward-auth example: starts it in block mode, checks the answers through the proxy, stops it.
# Usage (from the repository root):   bash examples/front/smoke.sh nginx|traefik|caddy|envoy
set -euo pipefail
p="${1:?proxy: nginx, traefik, caddy or envoy}"
dir="$(cd "$(dirname "$0")/$p" && pwd)"
dc() { docker compose -f "$dir/docker-compose.yml" "$@"; }
fail() { echo "::error::$p: $1"; dc logs --no-color || true; dc down -v || true; exit 1; }
export XDEFEND_MODE=block
dc up -d --build
code() { curl -s --path-as-is -o /dev/null -w '%{http_code}' "$@" || true; }
for i in $(seq 1 60); do [ "$(code http://127.0.0.1:8080/)" = "200" ] && break; sleep 1; done
expect() { local want="$1" what="$2"; shift 2; local got; got="$(code "$@")"; [ "$got" = "$want" ] || fail "$what: want $want, got $got"; echo "ok   $p  $what -> $got"; }
U=http://127.0.0.1:8080
expect 200 "normal path"                    "$U/"
expect 200 "normal path with a query"       "$U/?q=hello+world"
expect 403 "secret file probe"              "$U/.env"
expect 403 "SQL injection in the query"     "$U/item?id=1+UNION+SELECT+null%2Cnull"
expect 403 "probe sent with POST"           -X POST "$U/.git/config"
expect 403 "scanner User-Agent (headers passed)" -A "sqlmap/1.8" "$U/"
expect 403 "unsigned JWT (Authorization passed)" -H "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0." "$U/"
expect 403 "client-written URI headers ignored" -H "X-Original-URI: /" -H "X-Forwarded-Uri: /" -H "X-Original-Method: GET" -H "X-Forwarded-Method: GET" "$U/.env"
expect 403 "spoofed client IP headers"     -H "X-Forwarded-For: 6.6.6.6" -H "X-Real-IP: 6.6.6.6" -H "Forwarded: for=6.6.6.6" "$U/.env?spoof=1"
[ "$(docker inspect -f '{{.Config.User}}' "$(dc ps -q xdefend)")" = "node" ] || fail "xdefend does not run as node"
LOGS="$(dc logs --no-color xdefend 2>&1)"
case "$LOGS" in *'"front":"auth"'*) ;; *) fail "xdefend did not start in forward-auth mode" ;; esac
case "$LOGS" in *'"xdefend":"blocked"'*) ;; *) fail "no match log line" ;; esac
case "$LOGS" in *'"ip":"6.6.6.6"'*) fail "a client-written forwarding header chose the client IP" ;; esac
case "$LOGS" in *'front.auth-untrusted-peer'*|*'front.auth-misconfigured'*) fail "the proxy's checks were refused (trusted proxies or headers)" ;; esac
dc down -v
echo "PASS $p"

#!/usr/bin/env bash
# dandanplay-gateway 冒烟测试。在 VPS 上启动服务后执行：
#
#   BASE=http://127.0.0.1:8787 TOKEN='你的 DDP_PROXY_TOKENS 之一' ./smoke.sh
#
# 可选：ANIME=... 指定搜索词，EPISODE=... 指定一个已知 episodeId。
set -euo pipefail

BASE="${BASE:-http://127.0.0.1:8787}"
TOKEN="${TOKEN:-}"
ANIME="${ANIME:-孤独摇滚}"
EPISODE="${EPISODE:-}"

if [[ -z "$TOKEN" ]]; then
	echo "usage: BASE=http://127.0.0.1:8787 TOKEN=<proxy token> $0" >&2
	exit 2
fi

pass=0
fail=0

check() {
	local name="$1" expected="$2" actual="$3"
	if [[ "$actual" == "$expected" ]]; then
		printf 'ok   %-30s %s\n' "$name" "$actual"
		pass=$((pass + 1))
	else
		printf 'FAIL %-30s want %s, got %s\n' "$name" "$expected" "$actual"
		fail=$((fail + 1))
	fi
}

say() { printf '\n== %s\n' "$*"; }

say "1. healthz (no token)"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/healthz")
check "healthz" 200 "$code"

say "2. auth is required"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/api/v2/search/episodes?anime=x")
check "no token -> 401" 401 "$code"

say "3. search episodes"
body=$(curl -sS -H "X-Proxy-Token: $TOKEN" --get --data-urlencode "anime=$ANIME" "$BASE/api/v2/search/episodes")
printf '%s\n' "$body" | head -c 400
echo
if printf '%s' "$body" | grep -q '"success":true'; then
	echo "ok   search payload"
	pass=$((pass + 1))
else
	echo "FAIL search payload"
	fail=$((fail + 1))
fi

say "4. second call is served from cache"
header=$(curl -sS -D - -o /dev/null -H "X-Proxy-Token: $TOKEN" --get --data-urlencode "anime=$ANIME" "$BASE/api/v2/search/episodes" \
	| tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}')
check "X-Cache" "HIT" "$header"

say "5. danmaku"
if [[ -z "$EPISODE" ]] && command -v python3 >/dev/null 2>&1; then
	EPISODE=$(printf '%s' "$body" | python3 -c 'import json,sys
d = json.load(sys.stdin)
for a in d.get("animes", []):
    eps = a.get("episodes") or []
    if eps:
        print(eps[0]["episodeId"])
        break' 2>/dev/null || true)
fi
if [[ -n "$EPISODE" ]]; then
	code=$(curl -sS -o /tmp/ddp-comment.json -w '%{http_code}' -H "X-Proxy-Token: $TOKEN" \
		"$BASE/api/v2/comment/$EPISODE?withRelated=true&chConvert=1")
	check "comment status" 200 "$code"
	if [[ -s /tmp/ddp-comment.json ]]; then
		echo "ok   danmaku bytes: $(wc -c < /tmp/ddp-comment.json)"
		head -c 200 /tmp/ddp-comment.json
		echo
	fi
else
	echo "skip: 没有可用的 episodeId，可用 EPISODE=<id> 重跑"
fi

say "6. non-api path"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Proxy-Token: $TOKEN" "$BASE/v1/nope")
check "outside /api/v2 -> 404" 404 "$code"

say "7. invalid episode id (upstream decides)"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Proxy-Token: $TOKEN" "$BASE/api/v2/comment/abc")
if [[ "$code" == "400" || "$code" == "404" ]]; then
	printf 'ok   %-30s %s\n' "bad id" "$code"
	pass=$((pass + 1))
else
	printf 'FAIL %-30s want 400/404, got %s\n' "bad id" "$code"
	fail=$((fail + 1))
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]

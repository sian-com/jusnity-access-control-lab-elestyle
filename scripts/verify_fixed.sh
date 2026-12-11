#!/usr/bin/env bash
# solution（多層修正済み）で4つの層が別々に効いていて、正常な操作は壊れていないことを確かめる。
# 1件でも期待と違えば終了コード 1。起動直後の状態（監査ログが空）で実行すること。
# この解答の実装に合わせた検査（応答本文の完全一致、監査ログの値と並び、route の名前など）なので、
# 自分で直した実装に当てると、直し方が違うだけで落ちることがある（README の「答え合わせの手順」を参照）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18780}"
OPS_PORT="${LAB_OPS_PORT:-18781}"
BASE_URL="http://127.0.0.1:${PORT}"
OPS_URL="http://127.0.0.1:${OPS_PORT}"
SERVICE_ID="jusnity-merchant-console-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# req <METHOD> <URL> <TOKEN or -> <OUTFILE> [extra curl args...] : HTTP ステータスを出す（接続できなければ 000）
req() {
  local method="$1" url="$2" token="$3" out="$4"
  shift 4
  if [[ "$token" == "-" ]]; then
    curl -s -o "$out" -w '%{http_code}' -m 5 -X "$method" "$@" "$url" || true
  else
    curl -s -o "$out" -w '%{http_code}' -m 5 -X "$method" -H "Authorization: Bearer ${token}" "$@" "$url" || true
  fi
}

expect_code() {
  local label="$1" want="$2" got="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${label}: expected HTTP ${want}, got ${got}" >&2
    exit 1
  fi
}

# expect_body <file> <exact JSON> : 応答本文が指定の JSON と完全に一致すること
expect_body() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} (want {want!r})")
PY
}

# no_account_data <file> : 架空アカウントのメールアドレス・ユーザー名が1つも含まれないこと
no_account_data() {
  python3 - "$1" <<'PY'
import pathlib, sys
body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
for m in ("@example.invalid", "山田 太郎", "佐藤 花子", "鈴木 一郎", "サンプル商店", "サンプル食堂"):
    if m in body:
        sys.exit(f"FAIL: account data marker {m!r} leaked in a denied response")
PY
}

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_merchant_console -v ON_ERROR_STOP=1 -t -A -c "$1"
}

wait_ready() {
  local url="$1"
  for _ in $(seq 1 30); do
    resp="$(curl -fsS -m 2 "${url}/ready" 2>/dev/null || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-merchant-console-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL} and ${OPS_URL} ==="
if ! wait_ready "$BASE_URL"; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi
if ! wait_ready "$OPS_URL"; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not answer on the operator entry ${OPS_URL}" >&2
  exit 1
fi
fresh="$(psql_db "SELECT (SELECT count(*) FROM access_audit_logs) || ':' || (SELECT count(*) FROM security_alerts) || ':' || (SELECT count(*) FROM lab_accounts WHERE suspended_at IS NOT NULL OR NOT is_active);")"
if [[ "$fresh" != "0:0:0" ]]; then
  echo "ERROR: verify_fixed.sh must run on a freshly started stack (audit:alerts:changed_accounts=${fresh})." >&2
  echo "       Run: docker compose down -v && docker compose up -d --build" >&2
  exit 1
fi

echo "=== [1] Layer 1: function-level authorization on every operator function ==="
code="$(req GET "${OPS_URL}/ops/api/accounts" tok_ops_admin "$TMP_DIR/ops_search.json")"
expect_code "ops admin -> search (normal)" 200 "$code"
code="$(req GET "${OPS_URL}/ops/api/accounts/export" tok_ops_admin "$TMP_DIR/ops_export.json")"
expect_code "ops admin -> export (normal)" 200 "$code"
python3 - "$TMP_DIR/ops_search.json" "$TMP_DIR/ops_export.json" <<'PY'
import json, pathlib, sys
s = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
e = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
for label, d in (("search", s), ("export", e)):
    ids = [x.get("account_id") for x in d.get("items", [])]
    if d.get("count") != 5 or ids != [1001, 1002, 1003, 1004, 1005]:
        sys.exit(f"FAIL: ops admin {label} should list 5 merchant accounts, got count={d.get('count')} ids={ids}")
if set(e["items"][0].keys()) != {"account_id", "merchant_id", "username", "email"}:
    sys.exit(f"FAIL: unexpected export columns {set(e['items'][0].keys())}")
PY
code="$(req GET "${OPS_URL}/ops/api/accounts/export" - "$TMP_DIR/l1_anon.json")"
expect_code "unauthenticated -> export" 401 "$code"
expect_body "$TMP_DIR/l1_anon.json" '{"detail": "authentication_required"}'
code="$(req GET "${OPS_URL}/ops/api/accounts/export" invalid_token_for_lab "$TMP_DIR/l1_bad.json")"
expect_code "invalid token -> export" 401 "$code"
expect_body "$TMP_DIR/l1_bad.json" '{"detail": "authentication_required"}'
code="$(req GET "${OPS_URL}/ops/api/accounts/export" tok_merchant_b_owner "$TMP_DIR/l1_b.json")"
expect_code "merchant B -> export through the operator entry" 403 "$code"
expect_body "$TMP_DIR/l1_b.json" '{"detail": "forbidden"}'
no_account_data "$TMP_DIR/l1_b.json"
# ネットワークの位置に頼らず、アプリ自体が拒否していること（gateway を通さず api コンテナの中から直接呼ぶ）
direct="$(docker compose exec -T api python3 -c '
import urllib.request, urllib.error
r = urllib.request.Request("http://127.0.0.1:8000/ops/api/accounts/export", headers={"Authorization": "Bearer tok_merchant_b_owner"})
try:
    with urllib.request.urlopen(r, timeout=5) as resp:
        print(resp.status, resp.read().decode())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
')"
if [[ "$direct" != '403 {"detail":"forbidden"}' ]]; then
  echo "FAIL: merchant B -> export directly on the app should be 403 forbidden, got: ${direct}" >&2
  exit 1
fi
# 既定で拒否：app.routes を全部たどり、どの機能にも guard が付いていること。
# さらに main.py に「guard を付け忘れた /ops/ の機能」「POLICY に書き忘れた機能」「ファイルの最後に足した機能」を足した版を
# api コンテナの中で uvicorn から実際に起動し、起動を拒む（終了コード 3）ことを確かめる。元のままの版は起動することも確かめる
docker compose exec -T api python3 - <<'PY2'
import pathlib, subprocess, sys, tempfile, time
import main
problems = main.unprotected_routes(main.app)
if problems:
    sys.exit(f"FAIL: unprotected routes in the app: {problems}")
paths = sorted(getattr(r, "path", "") for r in main.app.routes)
src = pathlib.Path(main.__file__).read_text(encoding="utf-8")
anchor = "app.include_router(portal)\n"
if src.count(anchor) != 1:
    sys.exit("FAIL: could not find where routers are included in main.py")
variants = {
    "route added directly on the app without a guard": src.replace(anchor,
        '@app.get("/ops/api/accounts/new_feature", name="ops_new_feature")\n'
        "def _lab_new_feature():\n    return {'items': []}\n\n" + anchor),
    "route added on the ops router but missing from POLICY": src.replace(anchor,
        '@ops.get("/accounts/new_feature2", name="ops_new_feature2")\n'
        "def _lab_new_feature2():\n    return {'items': []}\n\n" + anchor),
    "route added at the very end of main.py without a guard": src +
        '\n\n@app.get("/ops/api/accounts/new_feature3", name="ops_new_feature3")\n'
        "def _lab_new_feature3():\n    return {'items': []}\n",
}


def start(code: str, port: int):
    d = tempfile.mkdtemp(dir="/tmp")
    pathlib.Path(d, "main.py").write_text(code, encoding="utf-8")
    log = pathlib.Path(d, "uvicorn.log")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app", "--app-dir", d, "--host", "127.0.0.1", "--port", str(port),
         "--no-access-log", "--lifespan", "on"],
        stdout=log.open("w"), stderr=subprocess.STDOUT)
    return proc, log


for i, (label, code) in enumerate(variants.items()):
    proc, log = start(code, 8091 + i)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
        sys.exit(f"FAIL: {label}: uvicorn kept running instead of refusing to start")
    out = log.read_text(encoding="utf-8", errors="replace")
    if proc.returncode != 3 or "refusing to start" not in out or "new_feature" not in out:
        sys.exit(f"FAIL: {label}: expected uvicorn to refuse to start (exit 3), got rc={proc.returncode}: {out[-400:]}")

# 対照：元のままの main.py は、同じ方法で起動できる（上の失敗が起動の仕方のせいではないこと）
proc, log = start(src, 8099)
started, deadline = False, time.time() + 30
while time.time() < deadline and proc.poll() is None:
    if "Application startup complete" in log.read_text(encoding="utf-8", errors="replace"):
        started = True
        break
    time.sleep(0.2)
proc.terminate()
proc.wait(timeout=10)
if not started:
    sys.exit(f"FAIL: the unmodified main.py did not start under uvicorn: {log.read_text(encoding='utf-8', errors='replace')[-400:]}")
print(f"PASS [1b]: all {len(paths)} routes are guarded ({', '.join(paths)}); uvicorn refuses to start (exit 3) when a /ops/ route "
      f"is added without a guard, missing from POLICY, or appended at the end of main.py; the unmodified app starts.")
PY2
echo "PASS [1]: operator search/export work for ops_admin; unauthenticated/invalid=401, merchant=403 (via operator entry and directly on the app)."

echo "=== [2] Layer 2: object-level authorization on merchant account operations ==="
code="$(req GET "${BASE_URL}/portal/api/accounts" tok_merchant_a_owner "$TMP_DIR/l2_list.json" -D "$TMP_DIR/l2_list.hdr")"
expect_code "merchant A -> own account list (normal)" 200 "$code"
code="$(req GET "${BASE_URL}/portal/api/accounts/1002" tok_merchant_a_owner "$TMP_DIR/l2_own.json")"
expect_code "merchant A -> own account 1002 (normal)" 200 "$code"
python3 - "$TMP_DIR/l2_list.json" "$TMP_DIR/l2_own.json" "$TMP_DIR/l2_list.hdr" <<'PY'
import json, pathlib, sys
lst = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
own = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
hdr = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").lower()
if [x.get("account_id") for x in lst.get("items", [])] != [1001, 1002]:
    sys.exit(f"FAIL: merchant A list should be [1001, 1002], got {lst}")
if own.get("account_id") != 1002 or own.get("email") != "shop-a-staff@example.invalid":
    sys.exit(f"FAIL: merchant A should read own account 1002, got {own}")
if "cache-control: no-store" not in hdr:
    sys.exit("FAIL: account responses must carry Cache-Control: no-store")
PY
# 加盟店の中の最小権限：スタッフは一覧を見られるが、アカウントの無効化（オーナーの締め出し）はできない
code="$(req GET "${BASE_URL}/portal/api/accounts" tok_merchant_a_staff "$TMP_DIR/l2_staff_list.json")"
expect_code "merchant A staff -> own account list (normal)" 200 "$code"
code="$(req POST "${BASE_URL}/portal/api/accounts/1001/deactivate" tok_merchant_a_staff "$TMP_DIR/l2_staff_deact.json")"
expect_code "merchant A staff -> deactivate owner 1001 (owner only)" 403 "$code"
expect_body "$TMP_DIR/l2_staff_deact.json" '{"detail": "forbidden"}'
state_1001="$(psql_db "SELECT is_active FROM lab_accounts WHERE account_id = 1001;")"
if [[ "$state_1001" != "t" ]]; then
  echo "FAIL: owner account 1001 must stay active after the staff's attempt, got ${state_1001}" >&2
  exit 1
fi
for spec in \
  "GET:/portal/api/accounts/1003:tok_merchant_a_owner" \
  "POST:/portal/api/accounts/1004/deactivate:tok_merchant_a_owner" \
  "GET:/portal/api/accounts/9999:tok_merchant_b_owner"; do
  IFS=: read -r method path tok <<< "$spec"
  code="$(req "$method" "${BASE_URL}${path}" "$tok" "$TMP_DIR/l2_deny.json")"
  expect_code "${tok} ${method} ${path} (other merchant / nonexistent)" 404 "$code"
  expect_body "$TMP_DIR/l2_deny.json" '{"detail": "not_found"}'
  no_account_data "$TMP_DIR/l2_deny.json"
done
state_1004="$(psql_db "SELECT is_active FROM lab_accounts WHERE account_id = 1004;")"
if [[ "$state_1004" != "t" ]]; then
  echo "FAIL: account 1004 (merchant B) must stay active after merchant A's attempt, got ${state_1004}" >&2
  exit 1
fi
code="$(req POST "${BASE_URL}/portal/api/accounts/1002/deactivate" tok_merchant_a_owner "$TMP_DIR/l2_deact_own.json")"
expect_code "merchant A -> deactivate own unused account 1002 (normal)" 200 "$code"
expect_body "$TMP_DIR/l2_deact_own.json" '{"account_id": 1002, "is_active": false}'
state_1002="$(psql_db "SELECT is_active FROM lab_accounts WHERE account_id = 1002;")"
if [[ "$state_1002" != "f" ]]; then
  echo "FAIL: account 1002 should be deactivated by its own merchant, got ${state_1002}" >&2
  exit 1
fi
code="$(req GET "${BASE_URL}/portal/api/accounts/1001" - "$TMP_DIR/l2_anon.json")"
expect_code "unauthenticated -> account 1001" 401 "$code"
expect_body "$TMP_DIR/l2_anon.json" '{"detail": "authentication_required"}'
echo "PASS [2]: own list/detail/deactivate work; staff cannot deactivate (403, owner only); other merchant's / nonexistent ids = identical 404 and 1004 stays active; unauthenticated = 401."

echo "=== [3] Layer 3: operator functions are not reachable on the public entry ==="
for path in "/ops/api/accounts" "/ops/api/accounts/export" "//ops/api/accounts/export" "/%6Fps/api/accounts/export" "/ops/../ops/api/accounts"; do
  code="$(req GET "${BASE_URL}${path}" tok_ops_admin "$TMP_DIR/l3_pub.txt" --path-as-is)"
  expect_code "ops admin -> ${path} on the public entry ${PORT}" 404 "$code"
  no_account_data "$TMP_DIR/l3_pub.txt"
done
code="$(req GET "${BASE_URL}/portal/../ops/api/accounts/export" tok_ops_admin "$TMP_DIR/l3_trav.txt" --path-as-is)"
expect_code "ops admin -> /portal/../ops/... on the public entry" 404 "$code"
no_account_data "$TMP_DIR/l3_trav.txt"
code="$(req GET "${BASE_URL}/portal/api/me" tok_merchant_a_owner "$TMP_DIR/l3_me.json")"
expect_code "merchant A -> /portal/api/me on the public entry (normal)" 200 "$code"
code="$(req GET "${OPS_URL}/portal/api/me" tok_merchant_a_owner "$TMP_DIR/l3_ops_portal.txt")"
expect_code "merchant portal is not served on the operator entry" 404 "$code"

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: expected api, db and gateway containers of this project to be running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$OPS_PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port, ops_port = sys.argv[1:6]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("api", api_cid), ("db", db_cid)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports}")
gw = inspect(gw_cid, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw.items() if v}
want = {"8080/tcp": port, "8081/tcp": ops_port}
if set(published) != set(want):
    sys.exit(f"FAIL: gateway should publish exactly 8080 and 8081, got {published}")
for k, binds in published.items():
    if len(binds) != 1 or binds[0].get("HostIp") != "127.0.0.1" or binds[0].get("HostPort") != want[k]:
        sys.exit(f"FAIL: gateway {k} must bind only 127.0.0.1:{want[k]}, got {binds}")
for name, cid in (("api", api_cid), ("db", db_cid)):
    nets = inspect(cid, "{{json .NetworkSettings.Networks}}") or {}
    if not nets:
        sys.exit(f"FAIL: {name} is not attached to any network")
    for net in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
        if internal != "true":
            sys.exit(f"FAIL: {name} is attached to non-internal network {net} (outbound traffic would be possible)")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3]: /ops/ (6 requests: 2 plain + 4 rewritten paths) = 404 on public ${PORT}; operator entry ${OPS_PORT} serves only /ops/; only gateway publishes 127.0.0.1 ports; api and db only on internal networks; api uid=${pid1_uid}."

echo "=== [4] Layer 4: audit trail, detection, account suspension and append-only audit tables ==="
for i in 1 2 3 4 5; do
  code="$(req GET "${OPS_URL}/ops/api/accounts?q=hanako.sato%40example.invalid" tok_merchant_c_owner "$TMP_DIR/l4_burst.json")"
  expect_code "merchant C -> operator search (denied attempt ${i})" 403 "$code"
  expect_body "$TMP_DIR/l4_burst.json" '{"detail": "forbidden"}'
done
code="$(req GET "${OPS_URL}/ops/api/accounts" tok_merchant_c_owner "$TMP_DIR/l4_after.json")"
expect_code "merchant C -> operator search after 5 denials" 403 "$code"
expect_body "$TMP_DIR/l4_after.json" '{"detail": "account_suspended"}'
code="$(req GET "${BASE_URL}/portal/api/me" tok_merchant_c_owner "$TMP_DIR/l4_me_c.json")"
expect_code "merchant C -> own /portal/api/me after suspension" 403 "$code"
expect_body "$TMP_DIR/l4_me_c.json" '{"detail": "account_suspended"}'
code="$(req GET "${BASE_URL}/portal/api/me" tok_merchant_a_owner "$TMP_DIR/l4_me_a.json")"
expect_code "merchant A -> /portal/api/me (other accounts are not blocked)" 200 "$code"
code="$(req GET "${OPS_URL}/ops/api/accounts" tok_ops_admin "$TMP_DIR/l4_ops.json")"
expect_code "ops admin -> search after the incident (normal)" 200 "$code"

psql_db "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_account_id, action, target_ref, decision, result_count FROM access_audit_logs) t;" > "$TMP_DIR/audit.json"
psql_db "SELECT coalesce(json_agg(t ORDER BY t.alert_id)::text, '[]') FROM (SELECT alert_id, actor_account_id, reason, denied_count FROM security_alerts) t;" > "$TMP_DIR/alerts.json"
susp="$(psql_db "SELECT string_agg(account_id::text, ',' ORDER BY account_id) FROM lab_accounts WHERE suspended_at IS NOT NULL;")"

python3 - "$TMP_DIR/audit.json" "$TMP_DIR/alerts.json" "$susp" <<'PY'
import json, pathlib, sys
audit_raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
alerts_raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
rows = json.loads(audit_raw)
alerts = json.loads(alerts_raw)
susp = sys.argv[3].strip()

D = "denied_forbidden"
expected = [
    (9001, "ops_search", "accounts", "allowed", 5),
    (9001, "ops_export", "accounts", "allowed", 5),
    (None, "ops_export", "accounts", "denied_unauthenticated", 0),
    (None, "ops_export", "accounts", "denied_unauthenticated", 0),
    (1003, "ops_export", "accounts", D, 0),
    (1003, "ops_export", "accounts", D, 0),
    (1001, "portal_list", "merchant:1", "allowed", 2),
    (1001, "portal_detail", "account:1002", "allowed", 1),
    (1002, "portal_list", "merchant:1", "allowed", 2),
    (1002, "portal_deactivate", "account:1001", D, 0),
    (1001, "portal_detail", "account:1003", "denied_not_found", 0),
    (1001, "portal_deactivate", "account:1004", "denied_not_found", 0),
    (1003, "portal_detail", "account:9999", "denied_not_found", 0),
    (1001, "portal_deactivate", "account:1002", "allowed", 1),
    (None, "portal_detail", "account:1001", "denied_unauthenticated", 0),
] + [(1005, "ops_search", "accounts", D, 0)] * 5 + [
    (1005, "ops_search", "accounts", "denied_suspended", 0),
    (9001, "ops_search", "accounts", "allowed", 5),
]
actual = [(r["actor_account_id"], r["action"], r["target_ref"], r["decision"], r["result_count"]) for r in rows]
if actual != expected:
    lines = [f"  #{i+1}: want={w} got={g}" for i, (w, g) in enumerate(zip(expected, actual)) if w != g]
    sys.exit(f"FAIL: audit rows mismatch (want {len(expected)}, got {len(actual)})\n" + "\n".join(lines[:10]))
if [(a["actor_account_id"], a["reason"], a["denied_count"]) for a in alerts] != [(1005, "repeated_access_control_failures", 5)]:
    sys.exit(f"FAIL: expected exactly one alert for account 1005 with denied_count=5, got {alerts}")
if susp != "1005":
    sys.exit(f"FAIL: expected only account 1005 to be suspended, got {susp!r}")
from urllib.parse import unquote_plus
texts = [audit_raw, alerts_raw, unquote_plus(audit_raw), unquote_plus(alerts_raw)]
for marker in ("@example.invalid", "example.invalid", "%40", "hanako", "taro.yamada", "ichiro", "tok_", "invalid_token",
               "山田 太郎", "佐藤 花子", "鈴木 一郎", "サンプル"):
    if any(marker.lower() in t.lower() for t in texts):
        sys.exit(f"FAIL: sensitive value {marker!r} recorded in audit/alert tables")
print(f"PASS [4a]: {len(actual)} requests matched 1-to-1 in access_audit_logs; 1 alert; only account 1005 suspended; no email/name/search term/token recorded.")
PY

# コンテナのログ（uvicorn・nginx）にも、検索語（URL 用に変換した形を含む）とトークンが残らないこと
docker compose logs --no-color api gateway > "$TMP_DIR/container.log" 2>&1
if [[ ! -s "$TMP_DIR/container.log" ]] || ! grep -q "/ops/api/accounts" "$TMP_DIR/container.log"; then
  echo "FAIL: could not read the gateway access log (expected requests to /ops/api/accounts to be logged)" >&2
  exit 1
fi
if grep -i -E "hanako|%40|example\.invalid|tok_|q=" "$TMP_DIR/container.log" >&2; then
  echo "FAIL: search terms or tokens were written to the container logs (lines above)" >&2
  exit 1
fi
echo "PASS [4b]: gateway/api container logs keep request paths but no query strings, search terms or tokens."

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("delete_audit", "DELETE FROM access_audit_logs"),
    ("update_audit", "UPDATE access_audit_logs SET decision = 'allowed'"),
    ("read_audit_target", "SELECT target_ref FROM access_audit_logs LIMIT 1"),
    ("delete_alerts", "DELETE FROM security_alerts"),
    ("update_alerts", "UPDATE security_alerts SET denied_count = 0"),
    ("read_alerts", "SELECT * FROM security_alerts LIMIT 1"),
    ("read_merchant_contact", "SELECT phone FROM lab_merchants LIMIT 1"),
    ("insert_session", "INSERT INTO lab_sessions (token, account_id) VALUES ('lab_forged', 1001)"),
    ("delete_account", "DELETE FROM lab_accounts WHERE account_id = 1003"),
    ("update_role", "UPDATE lab_accounts SET role = 'ops_admin' WHERE account_id = 1003"),
    ("lift_suspension", "UPDATE lab_accounts SET suspended_at = NULL WHERE account_id = 1005"),
    ("reactivate_account", "UPDATE lab_accounts SET is_active = TRUE WHERE account_id = 1002"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is a superuser")
    for label, sql in checks:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("unexpected_success")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded for the app DB role")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
print(f"PASS [4c]: app DB role is not superuser and {len(checks)} tamper/over-privilege operations were denied with SQLSTATE 42501.")
PY

# 同時に送った拒否でも、5回目の拒否で止まること（数える処理がアカウントごとに直列になっていること）。
# 加盟店B（1003）がここまでに受けた拒否の数を DB から数え、残りの回数をちょうど同時に送る
prior="$(psql_db "SELECT count(*) FROM access_audit_logs WHERE actor_account_id = 1003 AND decision IN ('denied_forbidden', 'denied_not_found');")"
python3 - "$OPS_URL" "$prior" <<'PY'
import sys, threading, urllib.error, urllib.request
ops_url, prior = sys.argv[1], int(sys.argv[2])
n = 5 - prior
if not 2 <= n <= 5:
    sys.exit(f"FAIL: unexpected number of earlier denials for account 1003: {prior}")
barrier, codes = threading.Barrier(n), []
def hit():
    req = urllib.request.Request(ops_url + "/ops/api/accounts", headers={"Authorization": "Bearer tok_merchant_b_owner"})
    barrier.wait()
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            codes.append(r.status)
    except urllib.error.HTTPError as e:
        codes.append(e.code)
threads = [threading.Thread(target=hit) for _ in range(n)]
for t in threads:
    t.start()
for t in threads:
    t.join()
if sorted(codes) != [403] * n:
    sys.exit(f"FAIL: concurrent denied requests from account 1003 should all be 403, got {codes}")
PY
state_1003="$(psql_db "SELECT (suspended_at IS NOT NULL)::text || ':' || coalesce((SELECT string_agg(denied_count::text, ',') FROM security_alerts WHERE actor_account_id = 1003), 'none') FROM lab_accounts WHERE account_id = 1003;")"
if [[ "$state_1003" != "true:5" ]]; then
  echo "FAIL: account 1003 should be suspended with exactly one alert (denied_count=5) right after ${prior}+$((5 - prior)) denials sent concurrently, got ${state_1003}" >&2
  exit 1
fi
echo "PASS [4d]: $((5 - prior)) denied requests sent at the same time still suspend account 1003 at exactly the 5th denial (one alert, denied_count=5)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"

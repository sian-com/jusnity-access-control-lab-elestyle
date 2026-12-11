import logging
import os
from contextlib import asynccontextmanager
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-merchant-console-lab"

# 層4：同じアカウントの拒否（403・404）が DENY_WINDOW_MINUTES 分以内に DENY_THRESHOLD 回に達したら停止する
DENY_THRESHOLD = 5
DENY_WINDOW_MINUTES = 10
COUNTED_DENIALS = ["denied_forbidden", "denied_not_found"]

logger = logging.getLogger("lab_app")


@asynccontextmanager
async def lifespan(application: FastAPI):
    # 既定で拒否：起動するときに app.routes を全部たどる（ファイルのどこで機能を足しても、ここで検査される）
    problems = unprotected_routes(application)
    if problems:
        raise RuntimeError("refusing to start: unprotected routes: " + "; ".join(problems))
    yield


app = FastAPI(title="Merchant Console Demo", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # DB のエラーの中身（SQL・値）は応答に出さない
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


@app.middleware("http")
async def no_store_for_api(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(("/portal/api/", "/ops/api/")):
        response.headers["Cache-Control"] = "no-store"
    return response


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def db_conn():
    """1つの要求で1つの接続を使う（認可・処理・監査ログを同じ接続で行う）。"""
    with get_conn() as conn:
        yield conn


# ---------------------------------------------------------------------------
# 層4：監査ログ・検知・停止（メールアドレス・ユーザー名・検索語・トークンは記録しない）
# ---------------------------------------------------------------------------

def record_audit(conn, actor_id: Optional[int], action: str, target_ref: str, decision: str, result_count: int = 0) -> None:
    with conn.cursor() as cur:
        if actor_id is not None and decision in COUNTED_DENIALS:
            # 同じアカウントの拒否を数える処理を、アカウントごとに直列にする（同時に来た要求でも5回目で止める）。
            # ロックはこのトランザクションの確定（下の commit）で外れる
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (actor_id,))
        cur.execute(
            """
            INSERT INTO access_audit_logs (actor_account_id, action, target_ref, decision, result_count)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_id, action, target_ref[:80], decision, result_count),
        )
        if actor_id is not None and decision in COUNTED_DENIALS:
            cur.execute(
                """
                SELECT count(*) AS cnt FROM access_audit_logs
                WHERE actor_account_id = %s AND decision = ANY(%s)
                  AND occurred_at > NOW() - make_interval(mins => %s)
                """,
                (actor_id, COUNTED_DENIALS, DENY_WINDOW_MINUTES),
            )
            denied = cur.fetchone()["cnt"]
            if denied >= DENY_THRESHOLD:
                cur.execute(
                    "UPDATE lab_accounts SET suspended_at = NOW() WHERE account_id = %s AND suspended_at IS NULL RETURNING account_id",
                    (actor_id,),
                )
                if cur.fetchone():
                    cur.execute(
                        "INSERT INTO security_alerts (actor_account_id, reason, denied_count) VALUES (%s, %s, %s)",
                        (actor_id, "repeated_access_control_failures", denied),
                    )
                    logger.warning("account %s suspended after %s denied attempts", actor_id, denied)
    conn.commit()


def lookup_account(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.merchant_id, a.username, a.email, a.role, a.suspended_at
            FROM lab_sessions s
            JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.token = %s AND a.is_active
            """,
            (token,),
        )
        return cur.fetchone()


# ---------------------------------------------------------------------------
# 層1・層2：認可の判定を1か所にまとめ、既定で拒否する
#   - /ops/api/ と /portal/api/ の機能は、入口ごとの APIRouter の dependencies で必ず guard を通る
#   - 機能ごとの許可は POLICY の1つの表に書く。表に無い機能は、どの役割でも拒否する
#   - 起動時に app.routes を全部たどり、guard の無い機能・表に無い機能があれば起動しない
# ---------------------------------------------------------------------------

OPS_ONLY = frozenset({"ops_admin"})
MERCHANTS = frozenset({"merchant_owner", "merchant_staff"})

# 入口ごとの上限：POLICY を書き間違えても、/ops/ は ops_admin 以外に、/portal/ は加盟店以外に開かない
AREA_ROLES = {"ops": OPS_ONLY, "portal": MERCHANTS}

# 機能（route の name）→（許す役割、監査ログの対象）。対象が None の機能は監査しない
POLICY = {
    "portal_me": (MERCHANTS, None),
    "portal_list": (MERCHANTS, "merchant:self"),
    "portal_detail": (MERCHANTS, "account:{account_id}"),
    # アカウントの無効化は加盟店のオーナーだけ（スタッフがオーナーを締め出せないようにする）
    "portal_deactivate": (frozenset({"merchant_owner"}), "account:{account_id}"),
    "ops_search": (OPS_ONLY, "accounts"),
    "ops_export": (OPS_ONLY, "accounts"),
}

# guard を通さずに公開してよい機能（死活確認だけ）
PUBLIC_ROUTES = {"/ready"}


def _target_ref(template: str, path_params: dict) -> str:
    # パスの値は利用者が書けるので、数字以外（メールアドレスなど）は監査ログに書かない
    safe = {k: (v if str(v).isdigit() and len(str(v)) <= 12 else "invalid") for k, v in path_params.items()}
    try:
        return template.format(**safe)
    except (KeyError, IndexError):
        return template.split("{", 1)[0] + "invalid"


def _guard(area: str, request: Request, conn, authorization: Optional[str]) -> dict:
    route = request.scope.get("route")
    name = getattr(route, "name", None)
    roles, target_tpl = POLICY.get(name, (frozenset(), None))
    allowed_roles = roles & AREA_ROLES.get(area, frozenset())
    action = name if target_tpl else None
    target = _target_ref(target_tpl, request.path_params) if target_tpl else ""

    acct = lookup_account(conn, authorization)
    if acct is None:
        if action:
            record_audit(conn, None, action, target, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    if acct["suspended_at"] is not None:
        if action:
            record_audit(conn, acct["account_id"], action, target, "denied_suspended")
        raise HTTPException(status_code=403, detail="account_suspended")
    if acct["role"] not in allowed_roles:
        if action:
            record_audit(conn, acct["account_id"], action, target, "denied_forbidden")
        elif name not in POLICY:
            logger.warning("denied by default: route %r is not in POLICY", name)
        raise HTTPException(status_code=403, detail="forbidden")
    return acct


def ops_guard(request: Request, conn=Depends(db_conn), authorization: Optional[str] = Header(default=None)) -> dict:
    return _guard("ops", request, conn, authorization)


def portal_guard(request: Request, conn=Depends(db_conn), authorization: Optional[str] = Header(default=None)) -> dict:
    return _guard("portal", request, conn, authorization)


ops = APIRouter(prefix="/ops/api", dependencies=[Depends(ops_guard)])
portal = APIRouter(prefix="/portal/api", dependencies=[Depends(portal_guard)])


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts WHERE merchant_id IS NOT NULL")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "accounts_seeded": cnt}


# ---------------------------------------------------------------------------
# 加盟店向けの管理画面（架空）
# ---------------------------------------------------------------------------

@portal.get("/me", name="portal_me")
def portal_me(acct: dict = Depends(portal_guard)):
    return {k: acct[k] for k in ("account_id", "merchant_id", "username", "email", "role")}


@portal.get("/accounts", name="portal_list")
def portal_list_accounts(acct: dict = Depends(portal_guard), conn=Depends(db_conn)):
    mid = acct["merchant_id"]
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email, role, is_active
            FROM lab_accounts WHERE merchant_id = %s ORDER BY account_id
            """,
            (mid,),
        )
        rows = cur.fetchall()
    record_audit(conn, acct["account_id"], "portal_list", f"merchant:{mid}", "allowed", len(rows))
    return {"count": len(rows), "items": rows}


@portal.get("/accounts/{account_id}", name="portal_detail")
def portal_get_account(account_id: int, acct: dict = Depends(portal_guard), conn=Depends(db_conn)):
    target = f"account:{account_id}"
    with conn.cursor() as cur:
        # オブジェクト単位の認可：持ち主の加盟店を SQL の条件に入れる（他の加盟店のものと存在しないものは同じ 404）
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email, role, is_active
            FROM lab_accounts WHERE account_id = %s AND merchant_id = %s
            """,
            (account_id, acct["merchant_id"]),
        )
        row = cur.fetchone()
    if not row:
        record_audit(conn, acct["account_id"], "portal_detail", target, "denied_not_found")
        raise HTTPException(status_code=404, detail="not_found")
    record_audit(conn, acct["account_id"], "portal_detail", target, "allowed", 1)
    return row


@portal.post("/accounts/{account_id}/deactivate", name="portal_deactivate")
def portal_deactivate_account(account_id: int, acct: dict = Depends(portal_guard), conn=Depends(db_conn)):
    target = f"account:{account_id}"
    if account_id == acct["account_id"]:
        record_audit(conn, acct["account_id"], "portal_deactivate", target, "rejected_self")
        raise HTTPException(status_code=400, detail="cannot_deactivate_self")
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE lab_accounts SET is_active = FALSE
            WHERE account_id = %s AND merchant_id = %s
            RETURNING account_id
            """,
            (account_id, acct["merchant_id"]),
        )
        row = cur.fetchone()
    if not row:
        conn.rollback()
        record_audit(conn, acct["account_id"], "portal_deactivate", target, "denied_not_found")
        raise HTTPException(status_code=404, detail="not_found")
    # 無効化と監査ログを同じトランザクションで確定する
    record_audit(conn, acct["account_id"], "portal_deactivate", target, "allowed", 1)
    return {"account_id": row["account_id"], "is_active": False}


# ---------------------------------------------------------------------------
# 運用者向けの管理システム（架空）：ops_guard を通るので、どの機能も ops_admin だけ
# ---------------------------------------------------------------------------

@ops.get("/accounts", name="ops_search")
def ops_search_accounts(q: str = "", acct: dict = Depends(ops_guard), conn=Depends(db_conn)):
    like = f"%{q[:64]}%"
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email, role, is_active
            FROM lab_accounts
            WHERE merchant_id IS NOT NULL AND (username ILIKE %s OR email ILIKE %s)
            ORDER BY account_id
            """,
            (like, like),
        )
        rows = cur.fetchall()
    # 検索語は個人情報を含み得るので記録しない
    record_audit(conn, acct["account_id"], "ops_search", "accounts", "allowed", len(rows))
    return {"count": len(rows), "items": rows}


@ops.get("/accounts/export", name="ops_export")
def ops_export_accounts(acct: dict = Depends(ops_guard), conn=Depends(db_conn)):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email
            FROM lab_accounts WHERE merchant_id IS NOT NULL ORDER BY account_id
            """
        )
        rows = cur.fetchall()
    record_audit(conn, acct["account_id"], "ops_export", "accounts", "allowed", len(rows))
    return {"count": len(rows), "items": rows}


app.include_router(portal)
app.include_router(ops)


# ---------------------------------------------------------------------------
# 既定で拒否：すべての機能に guard が付いているかを、起動時（lifespan）に app.routes から確かめる
# ---------------------------------------------------------------------------

AREA_GUARDS = {"/ops/": ops_guard, "/portal/": portal_guard}


def unprotected_routes(application: FastAPI) -> list[str]:
    """guard の付いていない機能・POLICY に無い機能・どの入口にも属さない機能を返す（空なら合格）。"""
    problems = []
    for route in application.routes:
        path = getattr(route, "path", "")
        if path in PUBLIC_ROUTES:
            continue
        if not isinstance(route, APIRoute):
            problems.append(f"{path}: not an APIRoute (no guard can be attached)")
            continue
        guard = next((g for prefix, g in AREA_GUARDS.items() if path.startswith(prefix)), None)
        if guard is None:
            problems.append(f"{path}: outside /ops/ and /portal/")
            continue
        if guard not in {d.call for d in route.dependant.dependencies}:
            problems.append(f"{path}: missing {guard.__name__}")
        if route.name not in POLICY:
            problems.append(f"{path}: route name {route.name!r} is not in POLICY")
    return problems


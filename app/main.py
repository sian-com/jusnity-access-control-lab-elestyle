import logging
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-merchant-console-lab"

# 層4：同じアカウントの拒否（403・404）が DENY_WINDOW_MINUTES 分以内に DENY_THRESHOLD 回に達したら停止する
DENY_THRESHOLD = 5
DENY_WINDOW_MINUTES = 10
COUNTED_DENIALS = ["denied_forbidden", "denied_not_found"]

logger = logging.getLogger("lab_app")
app = FastAPI(title="Merchant Console Demo", docs_url=None, redoc_url=None, openapi_url=None)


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


# ---------------------------------------------------------------------------
# 層4：監査ログ・検知・停止（メールアドレス・ユーザー名・検索語・トークンは記録しない）
# ---------------------------------------------------------------------------

def record_audit(conn, actor_id: Optional[int], action: str, target_ref: str, decision: str, result_count: int = 0) -> None:
    with conn.cursor() as cur:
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
# ---------------------------------------------------------------------------

ALLOWED_ROLES = {
    "ops": {"ops_admin"},
    "portal": {"merchant_owner", "merchant_staff"},
}


def authorize(conn, authorization: Optional[str], area: str, action: Optional[str], target_ref: str) -> dict:
    """認証・停止・役割（機能単位の認可）を確かめる。action が None のものは監査しない。"""
    acct = lookup_account(conn, authorization)
    if acct is None:
        if action:
            record_audit(conn, None, action, target_ref, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    if acct["suspended_at"] is not None:
        if action:
            record_audit(conn, acct["account_id"], action, target_ref, "denied_suspended")
        raise HTTPException(status_code=403, detail="account_suspended")
    if acct["role"] not in ALLOWED_ROLES.get(area, set()):
        if action:
            record_audit(conn, acct["account_id"], action, target_ref, "denied_forbidden")
        raise HTTPException(status_code=403, detail="forbidden")
    return acct


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts WHERE merchant_id IS NOT NULL")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "accounts_seeded": cnt}


# ---------------------------------------------------------------------------
# 加盟店向けの管理画面（架空）
# ---------------------------------------------------------------------------

@app.get("/portal/api/me")
def portal_me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authorize(conn, authorization, "portal", None, "me")
    return {k: acct[k] for k in ("account_id", "merchant_id", "username", "email", "role")}


@app.get("/portal/api/accounts")
def portal_list_accounts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authorize(conn, authorization, "portal", "portal_list", "merchant:self")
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


@app.get("/portal/api/accounts/{account_id}")
def portal_get_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"account:{account_id}"
    with get_conn() as conn:
        acct = authorize(conn, authorization, "portal", "portal_detail", target)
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


@app.post("/portal/api/accounts/{account_id}/deactivate")
def portal_deactivate_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"account:{account_id}"
    with get_conn() as conn:
        acct = authorize(conn, authorization, "portal", "portal_deactivate", target)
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
# 運用者向けの管理システム（架空）：すべての機能を ops_admin だけに許す
# ---------------------------------------------------------------------------

@app.get("/ops/api/accounts")
def ops_search_accounts(q: str = "", authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authorize(conn, authorization, "ops", "ops_search", "accounts")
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


@app.get("/ops/api/accounts/export")
def ops_export_accounts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authorize(conn, authorization, "ops", "ops_export", "accounts")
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

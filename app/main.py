import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-merchant-console-lab"
app = FastAPI(title="Merchant Console Demo", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def current_account(authorization: Optional[str]) -> dict:
    """Bearer トークンから有効なアカウントを引く（認証だけ。役割や加盟店の範囲は見ない）。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.merchant_id, a.username, a.email, a.role
            FROM lab_sessions s
            JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.token = %s AND a.is_active
            """,
            (token,),
        )
        acct = cur.fetchone()
    if not acct:
        raise HTTPException(status_code=401, detail="authentication_required")
    return acct


def require_ops_admin(authorization: Optional[str]) -> dict:
    acct = current_account(authorization)
    if acct["role"] != "ops_admin":
        raise HTTPException(status_code=403, detail="forbidden")
    return acct


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts WHERE merchant_id IS NOT NULL")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "accounts_seeded": cnt}


# ---------------------------------------------------------------------------
# 加盟店向けの管理画面（架空）：自分の加盟店のアカウントを見て、使っていないものを無効にする
# ---------------------------------------------------------------------------

@app.get("/portal/api/me")
def portal_me(authorization: Optional[str] = Header(default=None)):
    acct = current_account(authorization)
    return {k: acct[k] for k in ("account_id", "merchant_id", "username", "email", "role")}


@app.get("/portal/api/accounts")
def portal_list_accounts(authorization: Optional[str] = Header(default=None)):
    acct = current_account(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email, role, is_active
            FROM lab_accounts WHERE merchant_id = %s ORDER BY account_id
            """,
            (acct["merchant_id"],),
        )
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/portal/api/accounts/{account_id}")
def portal_get_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    # 不備（オブジェクト単位の認可）：ログインしていることしか確かめず、
    # 指定された account_id が自分の加盟店のアカウントかどうかを確かめていない。
    _acct = current_account(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email, role, is_active
            FROM lab_accounts WHERE account_id = %s AND merchant_id IS NOT NULL
            """,
            (account_id,),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.post("/portal/api/accounts/{account_id}/deactivate")
def portal_deactivate_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    # 不備（オブジェクト単位の認可）：他の加盟店のアカウントでも無効にできてしまう。
    acct = current_account(authorization)
    if account_id == acct["account_id"]:
        raise HTTPException(status_code=400, detail="cannot_deactivate_self")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE lab_accounts SET is_active = FALSE WHERE account_id = %s AND merchant_id IS NOT NULL RETURNING account_id",
            (account_id,),
        )
        row = cur.fetchone()
        conn.commit()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"account_id": row["account_id"], "is_active": False}


# ---------------------------------------------------------------------------
# 運用者向けの管理システム（架空）：全加盟店のアカウントを検索・書き出しする
# ---------------------------------------------------------------------------

@app.get("/ops/api/accounts")
def ops_search_accounts(q: str = "", authorization: Optional[str] = Header(default=None)):
    # こちらの機能は運用者（ops_admin）だけに絞れている。
    require_ops_admin(authorization)
    like = f"%{q}%"
    with get_conn() as conn, conn.cursor() as cur:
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
    return {"count": len(rows), "items": rows}


@app.get("/ops/api/accounts/export")
def ops_export_accounts(authorization: Optional[str] = Header(default=None)):
    # 不備（機能単位の認可）：後から足した書き出し機能で、運用者かどうかの確認を付け忘れている。
    # 加盟店のアカウントでログインしていれば、全加盟店のユーザー名・メールアドレス・内部識別子を取得できる。
    current_account(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, merchant_id, username, email
            FROM lab_accounts WHERE merchant_id IS NOT NULL ORDER BY account_id
            """
        )
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}

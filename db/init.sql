-- 教材用の架空データベース初期化スクリプト（solution：アプリ用ロールの最小権限・追記専用の監査ログ）
-- 実在の事業者・人物・連絡先・認証情報は一切含まない

CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_merchant_console FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE TABLE lab_merchants (
    merchant_id INTEGER PRIMARY KEY,
    merchant_name TEXT NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL
);

INSERT INTO lab_merchants (merchant_id, merchant_name, address, phone) VALUES
    (1, '架空加盟店A サンプル商店', '東京都サンプル区一丁目1-1', '000-0000-0011'),
    (2, '架空加盟店B サンプル食堂', '東京都サンプル区二丁目2-2', '000-0000-0012'),
    (3, '架空加盟店C サンプル書房', '東京都サンプル区三丁目3-3', '000-0000-0013');

-- 管理画面のアカウント（account_id がシステム内部識別子。username には氏名や店舗名が入ることがある）
CREATE TABLE lab_accounts (
    account_id INTEGER PRIMARY KEY,
    merchant_id INTEGER REFERENCES lab_merchants(merchant_id),
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('merchant_owner', 'merchant_staff', 'ops_admin')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    suspended_at TIMESTAMPTZ
);

INSERT INTO lab_accounts (account_id, merchant_id, username, email, role) VALUES
    (1001, 1, '山田 太郎', 'taro.yamada@example.invalid', 'merchant_owner'),
    (1002, 1, 'サンプル商店 本店スタッフ', 'shop-a-staff@example.invalid', 'merchant_staff'),
    (1003, 2, '佐藤 花子', 'hanako.sato@example.invalid', 'merchant_owner'),
    (1004, 2, 'サンプル食堂 経理', 'shop-b-accounting@example.invalid', 'merchant_staff'),
    (1005, 3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', 'merchant_owner'),
    (9001, NULL, '運用担当 伊藤 美咲', 'ops-ito@example.invalid', 'ops_admin');

-- 教材用の固定デモトークン（実在の認証情報ではない）
CREATE TABLE lab_sessions (
    token TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO lab_sessions (token, account_id) VALUES
    ('tok_merchant_a_owner', 1001),
    ('tok_merchant_a_staff', 1002),
    ('tok_merchant_b_owner', 1003),
    ('tok_merchant_c_owner', 1005),
    ('tok_ops_admin', 9001);

-- 監査ログと検知アラート（アプリ用ロールは追記だけができ、更新・削除はできない）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_account_id INTEGER,
    action TEXT NOT NULL CHECK (action IN ('portal_list', 'portal_detail', 'portal_deactivate', 'ops_search', 'ops_export')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 80),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_suspended', 'denied_forbidden', 'denied_not_found', 'rejected_self')),
    result_count INTEGER NOT NULL DEFAULT 0 CHECK (result_count >= 0)
);

CREATE TABLE security_alerts (
    alert_id SERIAL PRIMARY KEY,
    raised_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_account_id INTEGER,
    reason TEXT NOT NULL CHECK (reason IN ('repeated_access_control_failures')),
    denied_count INTEGER NOT NULL DEFAULT 0 CHECK (denied_count >= 0)
);

-- アプリ用ロールには、使う列と操作だけを許す（lab_merchants の住所・電話は読めない）
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE lab_merchant_console TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT (account_id, merchant_id, username, email, role, is_active, suspended_at) ON lab_accounts TO lab_app;
GRANT UPDATE (is_active, suspended_at) ON lab_accounts TO lab_app;
GRANT SELECT (token, account_id) ON lab_sessions TO lab_app;

-- 無効化と停止は「付ける」だけをアプリに許す。外す（停止の解除・再有効化）のは DB の管理者（スーパーユーザー）だけ。
-- 列の権限では値の向きまで絞れないので、トリガーで 42501 を返す
CREATE FUNCTION forbid_unsuspend_by_app() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RETURN NEW;
    END IF;
    IF OLD.suspended_at IS NOT NULL AND NEW.suspended_at IS DISTINCT FROM OLD.suspended_at THEN
        RAISE EXCEPTION 'suspension can only be lifted by a database administrator' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT OLD.is_active AND NEW.is_active THEN
        RAISE EXCEPTION 'reactivation can only be done by a database administrator' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER lab_accounts_forbid_unsuspend
    BEFORE UPDATE OF is_active, suspended_at ON lab_accounts
    FOR EACH ROW EXECUTE FUNCTION forbid_unsuspend_by_app();

-- 監査ログ：追記と、拒否の回数を数えるための3列の参照だけ
GRANT INSERT (actor_account_id, action, target_ref, decision, result_count) ON access_audit_logs TO lab_app;
GRANT SELECT (actor_account_id, decision, occurred_at) ON access_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO lab_app;

-- 検知アラート：追記だけ
GRANT INSERT (actor_account_id, reason, denied_count) ON security_alerts TO lab_app;
GRANT USAGE ON SEQUENCE security_alerts_alert_id_seq TO lab_app;

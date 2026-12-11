-- 教材用の架空データベース初期化スクリプト（実在の事業者・人物・連絡先・認証情報は一切含まない）

CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_demo_pass';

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

-- 監査ログと検知アラートの置き場所（main では何も書き込まれない）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_account_id INTEGER,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE security_alerts (
    alert_id SERIAL PRIMARY KEY,
    raised_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_account_id INTEGER,
    reason TEXT NOT NULL,
    denied_count INTEGER NOT NULL DEFAULT 0
);

-- 権限の付け過ぎ：アプリ用ロールに全テーブルの全操作（監査ログの更新・削除を含む）を許している
GRANT CONNECT ON DATABASE lab_merchant_console TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT ALL ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO lab_app;

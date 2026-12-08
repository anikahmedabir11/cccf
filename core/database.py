import os
import sqlite3
import time

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "licenses.db")

def get_db_conection():
    con = sqlite3.connect(DB_PATH, timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=5000")
    return con

def init_datbase():
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS resellers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reseller_name TEXT UNIQUE NOT NULL,
            token_secret TEXT UNIQUE NOT NULL,
            balance_keys INTEGER DEFAULT 10,
            is_unlimited INTEGER DEFAULT 0,
            can_reset_hwid INTEGER DEFAULT 1,
            can_disable_hwid INTEGER DEFAULT 0,
            can_ban_keys INTEGER DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            custom_banner_url TEXT DEFAULT '',
            custom_banner_link TEXT DEFAULT 'https://www.youtube.com/@TenzoXCODE',
            created_at INTEGER NOT NULL
        )
    """)
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN custom_banner_url TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN custom_banner_link TEXT DEFAULT 'https://www.youtube.com/@TenzoXCODE'")
    except Exception:
        pass
    cur.execute("""
        CREATE TABLE IF NOT EXISTS licesnes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            licesne_key TEXT UNIQUE NOT NULL,
            reseller_id INTEGER DEFAULT 0,
            user_label TEXT,
            hwid_val TEXT,
            hwid_lock INTEGER DEFAULT 1,
            status TEXT DEFAULT 'active',
            expirty_timestamp INTEGER NOT NULL,
            max_hwid_resets INTEGER DEFAULT 3,
            hwid_resets_used INTEGER DEFAULT 0,
            created_at INTEGER NOT NULL,
            last_login_at INTEGER DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sesions (
            sesion_id TEXT PRIMARY KEY,
            licesne_key TEXT NOT NULL,
            hwid_val TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expirty_timestamp INTEGER NOT NULL,
            last_heartbeat INTEGER NOT NULL,
            is_active INTEGER DEFAULT 1,
            sync_token TEXT,
            sync_token_expirty INTEGER DEFAULT 0,
            sync_consumed INTEGER DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS app_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version_str TEXT UNIQUE NOT NULL,
            file_name TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            file_size INTEGER DEFAULT 0,
            changelog TEXT,
            is_latest INTEGER DEFAULT 1,
            created_at INTEGER NOT NULL
        )
    """)
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN email TEXT")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN password_hash TEXT")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN client_version TEXT DEFAULT '1.0'")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE resellers ADD COLUMN can_disable_hwid INTEGER DEFAULT 0")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE licesnes ADD COLUMN hwid_lock INTEGER DEFAULT 1")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE sesions ADD COLUMN sync_token TEXT")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE sesions ADD COLUMN sync_token_expirty INTEGER DEFAULT 0")
    except Exception:
        pass
    try:
        cur.execute("ALTER TABLE sesions ADD COLUMN sync_consumed INTEGER DEFAULT 0")
    except Exception:
        pass
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_loggs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_name TEXT,
            licesne_key TEXT,
            hwid_val TEXT,
            action_type TEXT,
            timestamp INTEGER NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS banned_hwids (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hwid_val TEXT UNIQUE NOT NULL,
            reason TEXT,
            banned_at INTEGER NOT NULL
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_banned_hwids ON banned_hwids(hwid_val)")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS web_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_token TEXT UNIQUE NOT NULL,
            user_type TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            cred_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_active INTEGER NOT NULL,
            is_active INTEGER DEFAULT 1
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_web_sessions_token ON web_sessions(session_token)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_web_sessions_active ON web_sessions(is_active, expires_at)")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS app_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT
        )
    """)
    cur.execute("INSERT OR IGNORE INTO app_settings (setting_key, setting_value) VALUES ('client_version', '1.0')")
    con.commit()
    con.close()


DEFAULT_CLIENT_VERSION = "1.0"


def normalize_version(value):
    if value is None:
        return ""
    text = str(value).strip()
    if text[:1] in ("v", "V"):
        text = text[1:].strip()
    return text


def get_owner_client_version(con=None):
    own_con = con is None
    if own_con:
        con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("SELECT setting_value FROM app_settings WHERE setting_key = 'client_version'")
        row = cur.fetchone()
        value = normalize_version(row["setting_value"]) if row else ""
        return value or DEFAULT_CLIENT_VERSION
    finally:
        if own_con:
            con.close()


def set_owner_client_version(value, con=None):
    version = normalize_version(value) or DEFAULT_CLIENT_VERSION
    own_con = con is None
    if own_con:
        con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("""
            INSERT INTO app_settings (setting_key, setting_value) VALUES ('client_version', ?)
            ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value
        """, (version,))
        if own_con:
            con.commit()
    finally:
        if own_con:
            con.close()
    return version


def get_reseller_client_version(reseller_id, con=None):
    if not reseller_id or reseller_id <= 0:
        return DEFAULT_CLIENT_VERSION
    own_con = con is None
    if own_con:
        con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("SELECT client_version FROM resellers WHERE id = ?", (reseller_id,))
        row = cur.fetchone()
        value = normalize_version(row["client_version"]) if row else ""
        return value or DEFAULT_CLIENT_VERSION
    finally:
        if own_con:
            con.close()


def get_app_setting(key, default="", con=None):
    own_con = con is None
    if own_con:
        con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("SELECT setting_value FROM app_settings WHERE setting_key = ?", (key,))
        row = cur.fetchone()
        if row and row["setting_value"] is not None:
            return row["setting_value"]
        return default
    finally:
        if own_con:
            con.close()


def set_app_setting(key, value, con=None):
    own_con = con is None
    if own_con:
        con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("""
            INSERT INTO app_settings (setting_key, setting_value) VALUES (?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value
        """, (key, value))
        if own_con:
            con.commit()
    finally:
        if own_con:
            con.close()

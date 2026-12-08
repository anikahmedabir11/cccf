import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "licenses.db")
DEFAULT_CLIENT_VERSION = "1.0"


def get_db_conection():
    con = sqlite3.connect(DB_PATH, timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=5000")
    return con


def init_datbase():
    con = get_db_conection()
    try:
        cur = con.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT
            )
        """)
        cur.execute(
            "INSERT OR IGNORE INTO app_settings (setting_key, setting_value) VALUES ('client_version', ?)",
            (DEFAULT_CLIENT_VERSION,),
        )
        con.commit()
    finally:
        con.close()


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

import os
import time
import secrets
import hashlib
from typing import Optional, List
from fastapi import APIRouter, Header, HTTPException, Depends, UploadFile, File, Form
from pydantic import BaseModel
from core.database import (
    DEFAULT_CLIENT_VERSION,
    get_app_setting,
    get_db_conection,
    get_owner_client_version,
    get_reseller_client_version,
    normalize_version,
    set_app_setting,
    set_owner_client_version,
)
from core.security import ADMIN_MASTER_SEKRET

router = APIRouter(prefix="/api/v1/web", tags=["Web Dashboard"])

WEB_ADMIN_EMAIL = os.getenv("WEB_ADMIN_EMAIL", "owner@example.com")
WEB_ADMIN_PASS = os.getenv("WEB_ADMIN_PASS", "UW+QmKIDSiNQSUau?1u9")

class WebLoginRequets(BaseModel):
    email: str
    password: str
    captcha_token: Optional[str] = None

class WebLicenseCreateRequets(BaseModel):
    nickname: Optional[str] = "Customer"
    prefix: Optional[str] = "TENZO-"
    unit: Optional[str] = "weeks"
    amount: Optional[int] = 1
    duration_type: Optional[str] = None
    custom_days: Optional[int] = None
    max_resets: int = 3
    hwid_lock: Optional[bool] = True

class WebLicenseUpdateRequets(BaseModel):
    licesne_key: str
    nickname: Optional[str] = None
    action: Optional[str] = None
    extra_days: Optional[int] = None
    hwid_lock: Optional[bool] = None

class WebLicenseDeleteRequets(BaseModel):
    licesne_key: str

class WebResellerCreateRequets(BaseModel):
    reseller_name: str
    email: str
    password: str
    balance_keys: int = 20
    is_unlimited: bool = False
    can_reset_hwid: bool = True
    can_disable_hwid: bool = False
    can_ban_keys: bool = False
    client_version: Optional[str] = "1.0"

class WebResellerUpdateRequets(BaseModel):
    reseller_id: int
    balance_keys: Optional[int] = None
    is_unlimited: Optional[bool] = None
    can_reset_hwid: Optional[bool] = None
    can_disable_hwid: Optional[bool] = None
    can_ban_keys: Optional[bool] = None
    is_active: Optional[bool] = None
    client_version: Optional[str] = None

class WebResellerDeleteRequets(BaseModel):
    reseller_id: int
    delete_keys: bool = False

class ResellerVersionUpdateRequets(BaseModel):
    client_version: str

def compute_admin_hash() -> str:
    return hashlib.sha256((WEB_ADMIN_EMAIL.strip().lower() + ":" + WEB_ADMIN_PASS.strip()).encode('utf-8')).hexdigest()

def get_current_web_user(authorization: Optional[str] = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="not authenticated")
    parts = authorization.split()
    token = parts[1] if len(parts) == 2 else parts[0]
    token = token.strip()
    curret_time = int(time.time())

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM web_sessions WHERE session_token = ? AND is_active = 1", (token,))
    ses = cur.fetchone()

    if not ses:
        con.close()
        raise HTTPException(status_code=401, detail="session not found or logged out")

    if curret_time > ses["expires_at"]:
        cur.execute("UPDATE web_sessions SET is_active = 0 WHERE session_token = ?", (token,))
        con.commit()
        con.close()
        raise HTTPException(status_code=401, detail="session expired please re-login")

    if ses["user_type"] == "admin":
        if ses["cred_hash"] != compute_admin_hash():
            cur.execute("UPDATE web_sessions SET is_active = 0 WHERE user_type = 'admin'")
            con.commit()
            con.close()
            raise HTTPException(status_code=401, detail="admin credentials rolled all active sessions invalidated")
        cur.execute("UPDATE web_sessions SET last_active = ? WHERE session_token = ?", (curret_time, token))
        con.commit()
        con.close()
        return {
            "role": "admin",
            "name": "Owner",
            "email": WEB_ADMIN_EMAIL,
            "id": 0,
            "secret_key": ADMIN_MASTER_SEKRET
        }

    if ses["user_type"] == "reseller":
        cur.execute("SELECT * FROM resellers WHERE id = ? AND is_active = 1", (ses["user_id"],))
        row = cur.fetchone()
        if not row:
            cur.execute("UPDATE web_sessions SET is_active = 0 WHERE session_token = ?", (token,))
            con.commit()
            con.close()
            raise HTTPException(status_code=401, detail="reseller deactivated or deleted")
        current_res_hash = hashlib.sha256((row["email"].strip().lower() + ":" + row["password_hash"].strip()).encode('utf-8')).hexdigest()
        if ses["cred_hash"] != current_res_hash:
            cur.execute("UPDATE web_sessions SET is_active = 0 WHERE session_token = ?", (token,))
            con.commit()
            con.close()
            raise HTTPException(status_code=401, detail="reseller credentials changed session invalidated")
        cur.execute("UPDATE web_sessions SET last_active = ? WHERE session_token = ?", (curret_time, token))
        con.commit()
        con.close()
        return {
            "role": "reseller",
            "name": row["reseller_name"],
            "email": row["email"],
            "id": row["id"],
            "balance_keys": row["balance_keys"],
            "is_unlimited": bool(row["is_unlimited"]),
            "can_reset_hwid": bool(row["can_reset_hwid"]),
            "can_disable_hwid": bool(row["can_disable_hwid"]),
            "can_ban_keys": bool(row["can_ban_keys"]),
            "client_version": row["client_version"] or "1.0",
            "secret_key": row["token_secret"]
        }

    con.close()
    raise HTTPException(status_code=401, detail="invalid web session token")

@router.post("/login")
def web_login(req_data: WebLoginRequets):
    em = req_data.email.strip().lower()
    pw = req_data.password.strip()
    curret_time = int(time.time())
    expires_at = curret_time + 86400

    if em == WEB_ADMIN_EMAIL.lower() and pw == WEB_ADMIN_PASS:
        session_token = "tz_adm_" + secrets.token_urlsafe(32)
        cred_hash = compute_admin_hash()
        con = get_db_conection()
        cur = con.cursor()
        cur.execute("""
            INSERT INTO web_sessions (session_token, user_type, user_id, email, cred_hash, created_at, expires_at, last_active, is_active)
            VALUES (?, 'admin', 0, ?, ?, ?, ?, ?, 1)
        """, (session_token, WEB_ADMIN_EMAIL, cred_hash, curret_time, expires_at, curret_time))
        con.commit()
        con.close()
        return {
            "status": "success",
            "token": session_token,
            "role": "admin",
            "name": "Owner",
            "email": WEB_ADMIN_EMAIL,
            "secret_key": ADMIN_MASTER_SEKRET
        }

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM resellers WHERE email = ? AND is_active = 1", (em,))
    res = cur.fetchone()

    if res and res["password_hash"] == pw:
        session_token = "tz_res_" + secrets.token_urlsafe(32)
        cred_hash = hashlib.sha256((em + ":" + pw).encode('utf-8')).hexdigest()
        cur.execute("""
            INSERT INTO web_sessions (session_token, user_type, user_id, email, cred_hash, created_at, expires_at, last_active, is_active)
            VALUES (?, 'reseller', ?, ?, ?, ?, ?, ?, 1)
        """, (session_token, res["id"], res["email"], cred_hash, curret_time, expires_at, curret_time))
        con.commit()
        con.close()
        return {
            "status": "success",
            "token": session_token,
            "role": "reseller",
            "name": res["reseller_name"],
            "email": res["email"],
            "balance_keys": res["balance_keys"],
            "is_unlimited": bool(res["is_unlimited"]),
            "can_reset_hwid": bool(res["can_reset_hwid"]),
            "can_disable_hwid": bool(res["can_disable_hwid"]),
            "can_ban_keys": bool(res["can_ban_keys"]),
            "client_version": res["client_version"] or "1.0",
            "secret_key": res["token_secret"]
        }

    con.close()
    raise HTTPException(status_code=401, detail="incorrect email or password")

@router.post("/logout")
def web_logout(authorization: Optional[str] = Header(None)):
    if authorization:
        parts = authorization.split()
        token = parts[1] if len(parts) == 2 else parts[0]
        con = get_db_conection()
        cur = con.cursor()
        cur.execute("UPDATE web_sessions SET is_active = 0 WHERE session_token = ?", (token.strip(),))
        con.commit()
        con.close()
    return {"status": "success", "message": "session terminated"}

@router.post("/sessions/terminate-all")
def web_terminate_all_sessions(user: dict = Depends(get_current_web_user)):
    con = get_db_conection()
    cur = con.cursor()
    if user["role"] == "admin":
        cur.execute("UPDATE web_sessions SET is_active = 0 WHERE user_type = 'admin'")
    else:
        cur.execute("UPDATE web_sessions SET is_active = 0 WHERE user_type = 'reseller' AND user_id = ?", (user["id"],))
    con.commit()
    con.close()
    return {"status": "success", "message": "all active sessions terminated"}

@router.get("/stats")
def web_get_stats(user: dict = Depends(get_current_web_user)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()

    if user["role"] == "admin":
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = 0")
        tot_lic = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = 0 AND status = 'active' AND expirty_timestamp > ?", (curret_time,))
        actv_lic = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = 0 AND status = 'banned'")
        banned_lic = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM resellers WHERE is_active = 1")
        tot_resellers = cur.fetchone()[0]
        cur.execute("""SELECT COUNT(*) FROM sesions s JOIN licesnes l ON s.licesne_key = l.licesne_key
                       WHERE l.reseller_id = 0 AND s.is_active = 1 AND s.expirty_timestamp > ?""", (curret_time,))
        online_ses = cur.fetchone()[0]
        cur.execute("SELECT version_str, sha256_hash FROM app_versions WHERE is_latest = 1 ORDER BY id DESC LIMIT 1")
        ver_row = cur.fetchone()
        latest_ver = ver_row["version_str"] if ver_row else "n/a"
        latest_hash = ver_row["sha256_hash"] if ver_row else "n/a"
        client_ver = get_owner_client_version(con)
    else:
        rid = user["id"]
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ?", (rid,))
        tot_lic = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ? AND status = 'active' AND expirty_timestamp > ?", (rid, curret_time))
        actv_lic = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ? AND status = 'banned'", (rid,))
        banned_lic = cur.fetchone()[0]
        tot_resellers = 0
        cur.execute("""
            SELECT COUNT(*) FROM sesions s 
            JOIN licesnes l ON s.licesne_key = l.licesne_key 
            WHERE l.reseller_id = ? AND s.is_active = 1 AND s.expirty_timestamp > ?
        """, (rid, curret_time))
        online_ses = cur.fetchone()[0]
        cur.execute("SELECT version_str, sha256_hash FROM app_versions WHERE is_latest = 1 ORDER BY id DESC LIMIT 1")
        ver_row = cur.fetchone()
        latest_ver = ver_row["version_str"] if ver_row else "n/a"
        latest_hash = ver_row["sha256_hash"] if ver_row else "n/a"
        client_ver = get_reseller_client_version(rid, con)

    con.close()
    return {
        "status": "success",
        "total_licenses": tot_lic,
        "active_licenses": actv_lic,
        "banned_licenses": banned_lic,
        "total_resellers": tot_resellers,
        "online_sessions": online_ses,
        "client_version": client_ver,
        "dll_version": latest_ver,
        "current_version": client_ver,
        "latest_sha256": latest_hash[:16] + "..." if len(latest_hash) > 16 else latest_hash,
        "secret_key": user.get("secret_key", "")
    }

@router.get("/licenses")
def web_get_licenses(search: Optional[str] = "", user: dict = Depends(get_current_web_user)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()

    if user["role"] == "admin":
        if search:
            cur.execute("""
                SELECT l.*, 'Owner' as reseller_name FROM licesnes l
                WHERE l.reseller_id = 0 AND (l.licesne_key LIKE ? OR l.user_label LIKE ? OR l.hwid_val LIKE ?)
                ORDER BY l.created_at DESC
            """, (f"%{search}%", f"%{search}%", f"%{search}%"))
        else:
            cur.execute("""
                SELECT l.*, 'Owner' as reseller_name FROM licesnes l
                WHERE l.reseller_id = 0
                ORDER BY l.created_at DESC LIMIT 200
            """)
    else:
        rid = user["id"]
        if search:
            cur.execute("""
                SELECT l.*, 'You' as reseller_name FROM licesnes l
                WHERE l.reseller_id = ? AND (l.licesne_key LIKE ? OR l.user_label LIKE ? OR l.hwid_val LIKE ?)
                ORDER BY l.created_at DESC
            """, (rid, f"%{search}%", f"%{search}%", f"%{search}%"))
        else:
            cur.execute("""
                SELECT l.*, 'You' as reseller_name FROM licesnes l
                WHERE l.reseller_id = ?
                ORDER BY l.created_at DESC LIMIT 200
            """, (rid,))

    rows = cur.fetchall()
    results = []
    for r in rows:
        results.append({
            "licesne_key": r["licesne_key"],
            "user_label": r["user_label"] or "No nickname",
            "reseller_name": r["reseller_name"] or "Owner",
            "hwid_val": r["hwid_val"],
            "hwid_lock": bool(r["hwid_lock"]) if "hwid_lock" in r.keys() else True,
            "status": r["status"],
            "expirty_timestamp": r["expirty_timestamp"],
            "is_expirted": curret_time > r["expirty_timestamp"],
            "resets_used": r["hwid_resets_used"],
            "max_resets": r["max_hwid_resets"],
            "created_at": r["created_at"],
            "last_login_at": r["last_login_at"]
        })
    con.close()
    return {"status": "success", "count": len(results), "licenses": results}

@router.post("/licenses/create")
def web_create_license(req_data: WebLicenseCreateRequets, user: dict = Depends(get_current_web_user)):
    curret_time = int(time.time())
    
    if user["role"] == "reseller":
        con = get_db_conection()
        cur = con.cursor()
        cur.execute("SELECT balance_keys, is_unlimited FROM resellers WHERE id = ?", (user["id"],))
        res_info = cur.fetchone()
        if not res_info["is_unlimited"]:
            cur.execute("UPDATE resellers SET balance_keys = balance_keys - 1 WHERE id = ? AND balance_keys > 0", (user["id"],))
            if cur.rowcount == 0:
                con.close()
                raise HTTPException(status_code=403, detail="reseller quota exhausted contact admin")
    else:
        con = get_db_conection()
        cur = con.cursor()

    amt = req_data.amount if req_data.amount is not None else 1
    unit = (req_data.unit or "").lower()

    if unit == "hours":
        sec = amt * 3600
    elif unit == "days":
        sec = amt * 86400
    elif unit == "weeks":
        sec = amt * 7 * 86400
    elif unit == "months":
        sec = amt * 30 * 86400
    elif unit == "years":
        sec = amt * 365 * 86400
    elif unit == "lifetime":
        sec = 50 * 365 * 86400
    else:
        dur = req_data.duration_type
        if dur == "1_week":
            sec = 7 * 86400
        elif dur == "2_weeks":
            sec = 14 * 86400
        elif dur == "1_month":
            sec = 30 * 86400
        elif dur == "3_months":
            sec = 90 * 86400
        elif dur == "6_months":
            sec = 180 * 86400
        elif dur == "1_year":
            sec = 365 * 86400
        elif dur == "lifetime":
            sec = 50 * 365 * 86400
        else:
            days = req_data.custom_days or 30
            sec = days * 86400

    exp = curret_time + sec
    prefix = req_data.prefix.strip().upper() if req_data.prefix else "TENZO-"
    if not prefix.endswith("-") and not prefix.endswith("_"):
        prefix += "-"

    rand_a = secrets.token_hex(4).upper()
    rand_b = secrets.token_hex(4).upper()
    gen_key = f"{prefix}{rand_a}-{rand_b}"
    rid = user["id"] if user["role"] == "reseller" else 0

    hwid_lock = True if req_data.hwid_lock is None else bool(req_data.hwid_lock)
    if not hwid_lock and user["role"] == "reseller" and not user.get("can_disable_hwid"):
        con.close()
        raise HTTPException(status_code=403, detail="permission denied to disable hwid lock")

    cur.execute("""
        INSERT INTO licesnes (licesne_key, reseller_id, user_label, hwid_val, hwid_lock, status, expirty_timestamp, max_hwid_resets, hwid_resets_used, created_at)
        VALUES (?, ?, ?, NULL, ?, 'active', ?, ?, 0, ?)
    """, (gen_key, rid, req_data.nickname or "Customer", int(hwid_lock), exp, req_data.max_resets, curret_time))

    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, NULL, 'web_create_license', ?)
    """, (user["name"], gen_key, curret_time))

    con.commit()
    con.close()

    return {"status": "success", "licesne_key": gen_key, "expirty_timestamp": exp}

@router.post("/licenses/update")
def web_update_license(req_data: WebLicenseUpdateRequets, user: dict = Depends(get_current_web_user)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()

    if user["role"] == "reseller":
        cur.execute("SELECT * FROM licesnes WHERE licesne_key = ? AND reseller_id = ?", 
                    (req_data.licesne_key.strip(), user["id"]))
    else:
        cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="license key not found or unauthorized")

    if req_data.nickname is not None:
        cur.execute("UPDATE licesnes SET user_label = ? WHERE licesne_key = ?", 
                    (req_data.nickname.strip(), req_data.licesne_key.strip()))

    if req_data.action == "ban":
        if user["role"] == "reseller" and not user.get("can_ban_keys"):
            con.close()
            raise HTTPException(status_code=403, detail="permission denied to ban keys")
        new_st = "active" if row["status"] == "banned" else "banned"
        cur.execute("UPDATE licesnes SET status = ? WHERE licesne_key = ?", (new_st, req_data.licesne_key.strip()))
        if new_st == "banned":
            cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))

    if req_data.action == "extend" and req_data.extra_days:
        cur_exp = max(row["expirty_timestamp"], curret_time)
        new_exp = cur_exp + (req_data.extra_days * 86400)
        cur.execute("UPDATE licesnes SET expirty_timestamp = ?, status = 'active' WHERE licesne_key = ?", 
                    (new_exp, req_data.licesne_key.strip()))

    if req_data.hwid_lock is not None:
        if not req_data.hwid_lock and user["role"] == "reseller" and not user.get("can_disable_hwid"):
            con.close()
            raise HTTPException(status_code=403, detail="permission denied to disable hwid lock")
        cur.execute("UPDATE licesnes SET hwid_lock = ? WHERE licesne_key = ?",
                    (1 if req_data.hwid_lock else 0, req_data.licesne_key.strip()))
        if req_data.hwid_lock:
            cur.execute("UPDATE licesnes SET hwid_val = NULL WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
        cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))

    if req_data.action == "reset_hwid":
        if user["role"] == "reseller" and not user.get("can_reset_hwid"):
            con.close()
            raise HTTPException(status_code=403, detail="permission denied to reset hwid")
        cur.execute("UPDATE licesnes SET hwid_val = NULL WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
        cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))

    if req_data.action:
        log_action = req_data.action
    elif req_data.hwid_lock is not None:
        log_action = "hwid_lock_enabled" if req_data.hwid_lock else "hwid_lock_disabled"
    else:
        log_action = "update_nickname"

    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, NULL, ?, ?)
    """, (user["name"], req_data.licesne_key.strip(), log_action, curret_time))

    con.commit()
    con.close()
    return {"status": "success", "message": "license updated successfully"}

@router.post("/licenses/delete")
def web_delete_license(req_data: WebLicenseDeleteRequets, user: dict = Depends(get_current_web_user)):
    con = get_db_conection()
    cur = con.cursor()
    if user["role"] == "reseller":
        cur.execute("SELECT * FROM licesnes WHERE licesne_key = ? AND reseller_id = ?", 
                    (req_data.licesne_key.strip(), user["id"]))
    else:
        cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    
    if not cur.fetchone():
        con.close()
        raise HTTPException(status_code=404, detail="license not found or permission denied")

    cur.execute("DELETE FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("DELETE FROM sesions WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    con.commit()
    con.close()
    return {"status": "success", "message": f"license {req_data.licesne_key} removed permanently"}

@router.get("/resellers")
def web_get_resellers(user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM resellers ORDER BY created_at DESC")
    rows = cur.fetchall()
    resellers = []
    for r in rows:
        cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ?", (r["id"],))
        keys_count = cur.fetchone()[0]
        resellers.append({
            "id": r["id"],
            "reseller_name": r["reseller_name"],
            "email": r["email"] or "not set",
            "token_secret": r["token_secret"],
            "balance_keys": r["balance_keys"],
            "is_unlimited": bool(r["is_unlimited"]),
            "can_reset_hwid": bool(r["can_reset_hwid"]),
            "can_disable_hwid": bool(r["can_disable_hwid"]),
            "can_ban_keys": bool(r["can_ban_keys"]),
            "is_active": bool(r["is_active"]),
            "client_version": r["client_version"] or "1.0",
            "total_keys_created": keys_count
        })
    con.close()
    return {"status": "success", "resellers": resellers}

@router.post("/resellers/create")
def web_create_reseller(req_data: WebResellerCreateRequets, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    curret_time = int(time.time())
    new_token = secrets.token_hex(16)
    con = get_db_conection()
    cur = con.cursor()
    try:
        cur.execute("""
            INSERT INTO resellers (reseller_name, email, password_hash, token_secret, balance_keys, is_unlimited, can_reset_hwid, can_disable_hwid, can_ban_keys, is_active, client_version, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
        """, (req_data.reseller_name.strip(), req_data.email.strip().lower(), req_data.password.strip(),
              new_token, req_data.balance_keys, int(req_data.is_unlimited), int(req_data.can_reset_hwid),
              int(req_data.can_disable_hwid), int(req_data.can_ban_keys),
              normalize_version(req_data.client_version) or DEFAULT_CLIENT_VERSION, curret_time))
        con.commit()
    except Exception:
        con.close()
        raise HTTPException(status_code=400, detail="reseller name or email already exists")

    con.close()
    return {"status": "success", "message": "reseller created successfully", "token_secret": new_token}

@router.post("/resellers/update")
def web_update_reseller(req_data: WebResellerUpdateRequets, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM resellers WHERE id = ?", (req_data.reseller_id,))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="reseller not found")

    new_bal = row["balance_keys"] if req_data.balance_keys is None else req_data.balance_keys
    new_unlim = row["is_unlimited"] if req_data.is_unlimited is None else int(req_data.is_unlimited)
    new_reset = row["can_reset_hwid"] if req_data.can_reset_hwid is None else int(req_data.can_reset_hwid)
    new_disable = (row["can_disable_hwid"] if "can_disable_hwid" in row.keys() else 0) if req_data.can_disable_hwid is None else int(req_data.can_disable_hwid)
    new_ban = row["can_ban_keys"] if req_data.can_ban_keys is None else int(req_data.can_ban_keys)
    new_act = row["is_active"] if req_data.is_active is None else int(req_data.is_active)
    new_ver = row["client_version"] if req_data.client_version is None else (normalize_version(req_data.client_version) or DEFAULT_CLIENT_VERSION)

    cur.execute("""
        UPDATE resellers 
        SET balance_keys = ?, is_unlimited = ?, can_reset_hwid = ?, can_disable_hwid = ?, can_ban_keys = ?, is_active = ?, client_version = ?
        WHERE id = ?
    """, (new_bal, new_unlim, new_reset, new_disable, new_ban, new_act, new_ver, req_data.reseller_id))
    con.commit()
    con.close()
    return {"status": "success", "message": "reseller updated"}

@router.post("/resellers/delete")
def web_delete_reseller(req_data: WebResellerDeleteRequets, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM resellers WHERE id = ?", (req_data.reseller_id,))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="reseller not found")

    if req_data.delete_keys:
        cur.execute("DELETE FROM sesions WHERE licesne_key IN (SELECT licesne_key FROM licesnes WHERE reseller_id = ?)", (req_data.reseller_id,))
        cur.execute("DELETE FROM licesnes WHERE reseller_id = ?", (req_data.reseller_id,))
        keys_action = "keys_deleted"
    else:
        cur.execute("UPDATE licesnes SET reseller_id = 0 WHERE reseller_id = ?", (req_data.reseller_id,))
        keys_action = "keys_moved_to_owner"

    cur.execute("DELETE FROM web_sessions WHERE user_type = 'reseller' AND user_id = ?", (req_data.reseller_id,))
    cur.execute("DELETE FROM resellers WHERE id = ?", (req_data.reseller_id,))
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('admin', ?, NULL, ?, ?)
    """, (f"reseller:{row['reseller_name']}", f"reseller_deleted:{keys_action}", curret_time))
    con.commit()
    con.close()
    return {
        "status": "success",
        "message": f"reseller {row['reseller_name']} deleted",
        "keys_action": keys_action
    }

@router.post("/reseller/version")
def web_set_client_version(req_data: ResellerVersionUpdateRequets, user: dict = Depends(get_current_web_user)):
    version = normalize_version(req_data.client_version)
    if not version:
        raise HTTPException(status_code=400, detail="client_version must not be empty")
    if len(version) > 32:
        raise HTTPException(status_code=400, detail="client_version is too long")

    con = get_db_conection()
    if user["role"] == "admin":
        version = set_owner_client_version(version, con)
        con.commit()
        con.close()
        return {"status": "success", "scope": "owner", "client_version": version}

    cur = con.cursor()
    cur.execute("UPDATE resellers SET client_version = ? WHERE id = ?", (version, user["id"]))
    con.commit()
    con.close()
    return {"status": "success", "scope": "reseller", "client_version": version}

@router.delete("/reseller/version")
def web_clear_reseller_version(reseller_id: Optional[int] = None, user: dict = Depends(get_current_web_user)):
    con = get_db_conection()
    cur = con.cursor()

    if user["role"] == "admin":
        if reseller_id is None:
            con.close()
            raise HTTPException(status_code=400, detail="reseller_id is required")
        cur.execute("SELECT id FROM resellers WHERE id = ?", (reseller_id,))
        if not cur.fetchone():
            con.close()
            raise HTTPException(status_code=404, detail="reseller not found")
        target_id = reseller_id
        scope = "reseller"
    else:
        if reseller_id is not None and reseller_id != user["id"]:
            con.close()
            raise HTTPException(status_code=403, detail="reseller access denied")
        target_id = user["id"]
        scope = "self"

    cur.execute("UPDATE resellers SET client_version = NULL WHERE id = ?", (target_id,))
    con.commit()
    con.close()
    return {"status": "success", "scope": scope, "client_version": DEFAULT_CLIENT_VERSION}

@router.get("/versions")
def web_get_versions(user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin privileges required")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM app_versions ORDER BY created_at DESC")
    rows = cur.fetchall()
    con.close()
    return {"status": "success", "versions": [dict(r) for r in rows]}

@router.post("/versions/upload")
async def web_upload_dll_version(
    version_str: str = Form(...),
    changelog: Optional[str] = Form(""),
    file: UploadFile = File(...),
    user: dict = Depends(get_current_web_user)
):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin privileges required")

    file_bytes = await file.read()
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()
    file_size = len(file_bytes)
    curret_time = int(time.time())

    upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    archive_filename = f"TenzoDLL_{file_sha256[:16]}.dll"
    archive_path = os.path.join(upload_dir, archive_filename)
    with open(archive_path, "wb") as f:
        f.write(file_bytes)

    save_path = os.path.join(upload_dir, "TenzoDLL.dll")
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("UPDATE app_versions SET is_latest = 0")
    cur.execute("""
        INSERT INTO app_versions (version_str, file_name, sha256_hash, file_size, changelog, is_latest, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
    """, (version_str.strip(), archive_filename, file_sha256, file_size, changelog, curret_time))

    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('admin', 'SYSTEM', ?, 'dll_version_released', ?)
    """, (f"ver:{version_str}_sha:{file_sha256[:10]}", curret_time))

    con.commit()
    con.close()

    return {
        "status": "success",
        "message": f"Version {version_str} uploaded successfully",
        "sha256": file_sha256,
        "file_size": file_size
    }

class VersionActionRequest(BaseModel):
    version_id: int

@router.post("/versions/activate")
def web_activate_version(req_data: VersionActionRequest, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin privileges required")

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM app_versions WHERE id = ?", (req_data.version_id,))
    ver_row = cur.fetchone()
    if not ver_row:
        con.close()
        raise HTTPException(status_code=404, detail="version release not found")

    upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    archive_path = os.path.join(upload_dir, ver_row["file_name"])
    active_path = os.path.join(upload_dir, "TenzoDLL.dll")

    if os.path.exists(archive_path):
        import shutil
        shutil.copyfile(archive_path, active_path)

    cur.execute("UPDATE app_versions SET is_latest = 0")
    cur.execute("UPDATE app_versions SET is_latest = 1 WHERE id = ?", (req_data.version_id,))
    curret_time = int(time.time())
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('admin', 'SYSTEM', ?, 'dll_version_activated', ?)
    """, (f"ver:{ver_row['version_str']}_sha:{ver_row['sha256_hash'][:10]}", curret_time))
    con.commit()
    con.close()

    return {
        "status": "success",
        "message": f"Version {ver_row['version_str']} activated successfully",
        "version_str": ver_row["version_str"]
    }

@router.post("/versions/delete")
def web_delete_version(req_data: VersionActionRequest, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin privileges required")

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM app_versions WHERE id = ?", (req_data.version_id,))
    ver_row = cur.fetchone()
    if not ver_row:
        con.close()
        raise HTTPException(status_code=404, detail="version release not found")

    if ver_row["is_latest"] == 1:
        con.close()
        raise HTTPException(status_code=400, detail="cannot delete active release. activate another release first")

    upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    archive_path = os.path.join(upload_dir, ver_row["file_name"])
    if os.path.exists(archive_path) and not archive_path.endswith("TenzoDLL.dll"):
        try:
            os.remove(archive_path)
        except Exception:
            pass

    cur.execute("DELETE FROM app_versions WHERE id = ?", (req_data.version_id,))
    curret_time = int(time.time())
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('admin', 'SYSTEM', ?, 'dll_version_deleted', ?)
    """, (f"ver:{ver_row['version_str']}", curret_time))
    con.commit()
    con.close()

    return {
        "status": "success",
        "message": f"Version {ver_row['version_str']} deleted successfully"
    }

class WebBannedRemoveRequets(BaseModel):
    hwid_val: str

class WebBannerUpdateRequets(BaseModel):
    banner_url: str = ""
    banner_link: str = "https://www.youtube.com/@TenzoXCODE"

@router.get("/banned")
def web_get_banned_hwids(user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT id, hwid_val, reason, banned_at FROM banned_hwids ORDER BY banned_at DESC")
    rows = cur.fetchall()
    con.close()
    return {"status": "success", "banned": [dict(r) for r in rows]}

@router.post("/banned/remove")
def web_remove_banned_hwid(req_data: WebBannedRemoveRequets, user: dict = Depends(get_current_web_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin access required")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("DELETE FROM banned_hwids WHERE hwid_val = ?", (req_data.hwid_val.strip(),))
    removed = cur.rowcount
    con.commit()
    con.close()
    if removed == 0:
        raise HTTPException(status_code=404, detail="hwid is not banned")
    return {"status": "success", "message": "hwid unbanned"}

@router.get("/banner")
def web_get_banner(user: dict = Depends(get_current_web_user)):
    con = get_db_conection()
    cur = con.cursor()
    banner = ""
    link = "https://www.youtube.com/@TenzoXCODE"
    if user["role"] == "admin":
        banner = get_app_setting("banner_url", "", con)
        link = get_app_setting("banner_link", link, con)
    else:
        cur.execute("SELECT custom_banner_url, custom_banner_link FROM resellers WHERE id = ?", (user["id"],))
        r = cur.fetchone()
        if r:
            if r["custom_banner_url"]:
                banner = r["custom_banner_url"]
            if "custom_banner_link" in r.keys() and r["custom_banner_link"]:
                link = r["custom_banner_link"]
    con.close()
    return {"status": "success", "custom_banner_url": banner, "custom_banner_link": link}

@router.post("/banner")
def web_update_banner(req_data: WebBannerUpdateRequets, user: dict = Depends(get_current_web_user)):
    con = get_db_conection()
    cur = con.cursor()
    b_url = req_data.banner_url.strip() if req_data.banner_url else ""
    b_link = req_data.banner_link.strip() if req_data.banner_link else "https://www.youtube.com/@TenzoXCODE"
    if user["role"] == "admin":
        set_app_setting("banner_url", b_url, con)
        set_app_setting("banner_link", b_link, con)
    else:
        cur.execute("UPDATE resellers SET custom_banner_url = ?, custom_banner_link = ? WHERE id = ?", (b_url, b_link, user["id"]))
    con.commit()
    con.close()
    return {"status": "success", "custom_banner_url": b_url, "custom_banner_link": b_link}

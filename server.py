import os
import sqlite3
import time
import uuid
import secrets
import hashlib
from typing import Optional, List
from fastapi import FastAPI, Header, HTTPException, Depends
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Tenzo Auth Service", version="1.0.0")

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.db")
ADMIN_SEKRET = "1bad94bd1931bfcb107a770a15758660a7cdd2900e61f6ef"
VALID_CERT_HASHES = ["c8750f0d.0", "8bbe0e8d.0"]

def get_db_conection():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_datbase():
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS licesnes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            licesne_key TEXT UNIQUE NOT NULL,
            user_label TEXT,
            hwid_val TEXT,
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
            is_active INTEGER DEFAULT 1
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_loggs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            licesne_key TEXT,
            hwid_val TEXT,
            action_type TEXT,
            timestamp INTEGER NOT NULL
        )
    """)
    cur.execute("SELECT COUNT(*) FROM licesnes WHERE licesne_key = 'TENZO-TEST-KEY-0001'")
    if cur.fetchone()[0] == 0:
        curret_time = int(time.time())
        cur.execute("""
            INSERT INTO licesnes (licesne_key, user_label, hwid_val, status, expirty_timestamp, max_hwid_resets, hwid_resets_used, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, ('TENZO-TEST-KEY-0001', 'Developer Key', None, 'active', curret_time + 86400 * 30, 10, 0, curret_time))
    con.commit()
    con.close()

init_datbase()

class LoginRequets(BaseModel):
    licesne_key: str
    hwid_val: str
    cert_hash: str
    client_version: Optional[str] = "1.132.15"

class HeartbeatRequets(BaseModel):
    sesion_id: str
    hwid_val: str

class ResetHwidRequets(BaseModel):
    licesne_key: str
    old_hwid: Optional[str] = None

class CreateKeyRequets(BaseModel):
    user_label: Optional[str] = "Customer"
    duration_days: int = 30
    max_resets: int = 3

class AdminResetRequets(BaseModel):
    licesne_key: str

class AdminBanRequets(BaseModel):
    licesne_key: str
    ban: bool = True

class AdminExtendRequets(BaseModel):
    licesne_key: str
    extra_days: int = 30

def verify_admin_tokn(x_admin_token: Optional[str] = Header(None)):
    if not x_admin_token or x_admin_token != ADMIN_SEKRET:
        raise HTTPException(status_code=401, detail="unauthorized admin token invalid")
    return True

@app.post("/api/v1/auth/login")
def auth_login(req_data: LoginRequets):
    curret_time = int(time.time())
    
    if req_data.cert_hash not in VALID_CERT_HASHES:
        raise HTTPException(status_code=403, detail="cert pinning failed unauthorizd cert detected")

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    row = cur.fetchone()

    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="licesne key not found or invalid")

    if row["status"] == "banned":
        con.close()
        raise HTTPException(status_code=403, detail="licesne is suspended or banned")

    if curret_time > row["expirty_timestamp"]:
        cur.execute("UPDATE licesnes SET status = 'expired' WHERE licesne_key = ?", (req_data.licesne_key,))
        con.commit()
        con.close()
        raise HTTPException(status_code=403, detail="licesne has expirted please renew")

    saved_hwid = row["hwid_val"]
    if not saved_hwid:
        cur.execute("UPDATE licesnes SET hwid_val = ?, last_login_at = ? WHERE licesne_key = ?", 
                    (req_data.hwid_val.strip(), curret_time, req_data.licesne_key))
        saved_hwid = req_data.hwid_val.strip()
    elif saved_hwid != req_data.hwid_val.strip():
        con.close()
        raise HTTPException(status_code=403, detail="hwid lock mismatch please reset hwid")
    else:
        cur.execute("UPDATE licesnes SET last_login_at = ? WHERE licesne_key = ?", (curret_time, req_data.licesne_key))

    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key,))
    
    new_sesion = secrets.token_hex(24)
    sesion_expirty = curret_time + 7200
    cur.execute("""
        INSERT INTO sesions (sesion_id, licesne_key, hwid_val, created_at, expirty_timestamp, last_heartbeat, is_active)
        VALUES (?, ?, ?, ?, ?, ?, 1)
    """, (new_sesion, req_data.licesne_key, req_data.hwid_val.strip(), curret_time, sesion_expirty, curret_time))

    cur.execute("""
        INSERT INTO audit_loggs (licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, 'login_success', ?)
    """, (req_data.licesne_key, req_data.hwid_val.strip(), curret_time))

    con.commit()
    con.close()

    return {
        "status": "success",
        "sesion_id": new_sesion,
        "expirty_timestamp": row["expirty_timestamp"],
        "time_remianing_seconds": row["expirty_timestamp"] - curret_time,
        "hwid_resets_remianing": row["max_hwid_resets"] - row["hwid_resets_used"],
        "target_app_version": "1.132.15"
    }

@app.post("/api/v1/auth/sync")
def auth_sync(req_data: HeartbeatRequets):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM sesions WHERE sesion_id = ? AND is_active = 1", (req_data.sesion_id,))
    ses_row = cur.fetchone()

    if not ses_row:
        con.close()
        raise HTTPException(status_code=401, detail="sesion invalid or terminated")

    if ses_row["hwid_val"] != req_data.hwid_val.strip():
        con.close()
        raise HTTPException(status_code=403, detail="sesion hwid mismatch rejected")

    if curret_time > ses_row["expirty_timestamp"]:
        cur.execute("UPDATE sesions SET is_active = 0 WHERE sesion_id = ?", (req_data.sesion_id,))
        con.commit()
        con.close()
        raise HTTPException(status_code=401, detail="sesion expirted reauth required")

    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (ses_row["licesne_key"],))
    lic_row = cur.fetchone()
    if not lic_row or lic_row["status"] != "active" or curret_time > lic_row["expirty_timestamp"]:
        con.close()
        raise HTTPException(status_code=403, detail="licesne not active")

    cur.execute("UPDATE sesions SET last_heartbeat = ? WHERE sesion_id = ?", (curret_time, req_data.sesion_id))
    con.commit()
    con.close()

    dyn_offsets = {
        "game_facade": {
            "static_pointer": "0x539A9A4",
            "static_fields": "0x2C",
            "is_emulator": "0x8",
            "is_emulator_pool": "0x9",
            "is_rog_phone": "0xA",
            "is_special_pool": "0xB",
            "is_pc_client": "0xC",
            "subsystem_integrity": "0xD",
            "use_regional_game_var": "0x1A",
            "emulator_checked": "0x18",
            "return_lobby_reason": "0x14",
            "user_id": "0x10"
        },
        "antihack": {
            "static_pointer": "0x53775BC",
            "static_fields": "0x2C",
            "verdict1": "0x8",
            "verdict2": "0x9",
            "evidence": "0xA",
            "report_valid": "0xB"
        },
        "ggp": {
            "static_pointer": "0x54FB978",
            "static_fields": "0x2C",
            "uploaded_check_data": "0x8",
            "is_enable_tcp": "0x9",
            "is_transfer_report": "0xA"
        }
    }

    target_domain_whitelist = [
        "loginbp.ppmainecoonghj.com",
        "clientbp.ppmainecoonghj.com"
    ]

    return {
        "status": "success",
        "ofsets": dyn_offsets,
        "target_hosts": target_domain_whitelist,
        "banner_msg": "[00FF00]Tenzo Bypass - VIP ACTIVE\n\n[FFFFFF]Mobile Lobby Ready. Enjoy!\n\n[FFD700]Discord: discord.gg/uuPZS2mY6x",
        "hippo_spoof_enabled": True,
        "splash_spoof_enabled": True
    }

@app.post("/api/v1/auth/heartbeat")
def auth_heartbeat(req_data: HeartbeatRequets):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM sesions WHERE sesion_id = ? AND is_active = 1", (req_data.sesion_id,))
    ses_row = cur.fetchone()

    if not ses_row:
        con.close()
        raise HTTPException(status_code=401, detail="sesion not found or dead")

    if ses_row["hwid_val"] != req_data.hwid_val.strip():
        con.close()
        raise HTTPException(status_code=403, detail="sesion hijacked")

    if curret_time > ses_row["expirty_timestamp"]:
        cur.execute("UPDATE sesions SET is_active = 0 WHERE sesion_id = ?", (req_data.sesion_id,))
        con.commit()
        con.close()
        raise HTTPException(status_code=401, detail="sesion expirted")

    cur.execute("UPDATE sesions SET last_heartbeat = ? WHERE sesion_id = ?", (curret_time, req_data.sesion_id))
    con.commit()
    con.close()

    return {"status": "ok", "heartbeat_ack": curret_time}

@app.post("/api/v1/auth/reset_hwid")
def user_reset_hwid(req_data: ResetHwidRequets):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    row = cur.fetchone()

    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="licesne not found")

    if row["status"] != "active":
        con.close()
        raise HTTPException(status_code=403, detail="licesne not active")

    if row["hwid_resets_used"] >= row["max_hwid_resets"]:
        con.close()
        raise HTTPException(status_code=403, detail="max hwid reset limit reached contact support")

    new_resets = row["hwid_resets_used"] + 1
    cur.execute("UPDATE licesnes SET hwid_val = NULL, hwid_resets_used = ? WHERE licesne_key = ?", 
                (new_resets, req_data.licesne_key.strip()))
    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("""
        INSERT INTO audit_loggs (licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, 'hwid_reset_self', ?)
    """, (req_data.licesne_key.strip(), row["hwid_val"], curret_time))

    con.commit()
    con.close()

    return {
        "status": "success",
        "message": "hwid instnatly reset! next machine that logins will lock it",
        "resets_left": row["max_hwid_resets"] - new_resets
    }

@app.post("/api/v1/auth/logout")
def auth_logout(req_data: HeartbeatRequets):
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("UPDATE sesions SET is_active = 0 WHERE sesion_id = ?", (req_data.sesion_id,))
    con.commit()
    con.close()
    return {"status": "success", "message": "logged out"}

@app.post("/api/v1/admin/create_key")
def admin_create_key(req_data: CreateKeyRequets, _: bool = Depends(verify_admin_tokn)):
    curret_time = int(time.time())
    rand_segment = secrets.token_hex(4).upper()
    rand_segment2 = secrets.token_hex(4).upper()
    generated_key = f"TENZO-{rand_segment}-{rand_segment2}"
    expirty = curret_time + (req_data.duration_days * 86400)

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("""
        INSERT INTO licesnes (licesne_key, user_label, hwid_val, status, expirty_timestamp, max_hwid_resets, hwid_resets_used, created_at)
        VALUES (?, ?, NULL, 'active', ?, ?, 0, ?)
    """, (generated_key, req_data.user_label, expirty, req_data.max_resets, curret_time))
    con.commit()
    con.close()

    return {
        "status": "success",
        "licesne_key": generated_key,
        "user_label": req_data.user_label,
        "expirty_timestamp": expirty,
        "duration_days": req_data.duration_days
    }

@app.post("/api/v1/admin/reset_hwid")
def admin_force_reset_hwid(req_data: AdminResetRequets, _: bool = Depends(verify_admin_tokn)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key,))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="licesne key not found")

    cur.execute("UPDATE licesnes SET hwid_val = NULL WHERE licesne_key = ?", (req_data.licesne_key,))
    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key,))
    cur.execute("""
        INSERT INTO audit_loggs (licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, 'admin_force_hwid_reset', ?)
    """, (req_data.licesne_key, row["hwid_val"], curret_time))
    con.commit()
    con.close()

    return {"status": "success", "message": f"hwid cleared for {req_data.licesne_key}"}

@app.post("/api/v1/admin/ban_key")
def admin_ban_key(req_data: AdminBanRequets, _: bool = Depends(verify_admin_tokn)):
    status_to_set = "banned" if req_data.ban else "active"
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("UPDATE licesnes SET status = ? WHERE licesne_key = ?", (status_to_set, req_data.licesne_key))
    if req_data.ban:
        cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key,))
    con.commit()
    con.close()
    return {"status": "success", "licesne_key": req_data.licesne_key, "new_status": status_to_set}

@app.post("/api/v1/admin/extend_key")
def admin_extend_key(req_data: AdminExtendRequets, _: bool = Depends(verify_admin_tokn)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key,))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="licesne key not found")

    cur_exp = max(row["expirty_timestamp"], curret_time)
    new_exp = cur_exp + (req_data.extra_days * 86400)
    cur.execute("UPDATE licesnes SET expirty_timestamp = ?, status = 'active' WHERE licesne_key = ?", (new_exp, req_data.licesne_key))
    con.commit()
    con.close()
    return {"status": "success", "licesne_key": req_data.licesne_key, "new_expirty_timestamp": new_exp}

@app.get("/api/v1/admin/list_keys")
def admin_list_all_keys(_: bool = Depends(verify_admin_tokn)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes ORDER BY created_at DESC")
    rows = cur.fetchall()
    key_list = []
    for r in rows:
        key_list.append({
            "licesne_key": r["licesne_key"],
            "user_label": r["user_label"],
            "hwid_val": r["hwid_val"],
            "status": r["status"],
            "expirty_timestamp": r["expirty_timestamp"],
            "is_expirted": curret_time > r["expirty_timestamp"],
            "resets_used": r["hwid_resets_used"],
            "max_resets": r["max_hwid_resets"]
        })
    con.close()
    return {"status": "success", "count": len(key_list), "keys": key_list}

@app.get("/api/v1/admin/stats")
def admin_system_stats(_: bool = Depends(verify_admin_tokn)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT COUNT(*) FROM licesnes")
    tot_keys = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM licesnes WHERE status = 'active' AND expirty_timestamp > ?", (curret_time,))
    actv_keys = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM sesions WHERE is_active = 1 AND expirty_timestamp > ?", (curret_time,))
    online_sesions = cur.fetchone()[0]
    con.close()
    return {
        "status": "success",
        "total_keys": tot_keys,
        "active_valid_keys": actv_keys,
        "current_online_sessions": online_sesions
    }

if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=False)

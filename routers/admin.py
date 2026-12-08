import time
import secrets
from typing import Optional
from fastapi import APIRouter, Header, HTTPException, Depends
from core.database import get_db_conection
from core.security import ADMIN_MASTER_SEKRET
from models.schemas import (
    AdminCreateResellerRequets, AdminUpdateResellerRequets,
    AdminCreateKeyRequets, AdminResetHwidRequets,
    AdminBanKeyRequets, AdminExtendKeyRequets,
    AdminDeleteResellerRequets
)

router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])

def verify_master_admin(x_admin_token: Optional[str] = Header(None)):
    if not x_admin_token or x_admin_token.strip() != ADMIN_MASTER_SEKRET:
        raise HTTPException(status_code=401, detail="unauthorized master admin token invalid")
    return True

@router.post("/resellers/create")
def admin_create_reseller(req_data: AdminCreateResellerRequets, _: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    new_token = secrets.token_urlsafe(24)
    con = get_db_conection()
    cur = con.cursor()
    try:
        cur.execute("""
            INSERT INTO resellers (reseller_name, token_secret, balance_keys, is_unlimited, can_reset_hwid, can_ban_keys, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
        """, (req_data.reseller_name.strip(), new_token, req_data.balance_keys, 
              int(req_data.is_unlimited), int(req_data.can_reset_hwid), int(req_data.can_ban_keys), curret_time))
        con.commit()
        reseller_id = cur.lastrowid
    except Exception as e:
        con.close()
        raise HTTPException(status_code=400, detail="reseller name already exists")

    con.close()
    return {
        "status": "success",
        "reseller_id": reseller_id,
        "reseller_name": req_data.reseller_name,
        "token_secret": new_token,
        "balance_keys": req_data.balance_keys,
        "is_unlimited": req_data.is_unlimited,
        "can_reset_hwid": req_data.can_reset_hwid,
        "can_ban_keys": req_data.can_ban_keys
    }

@router.post("/resellers/update")
def admin_update_reseller(req_data: AdminUpdateResellerRequets, _: bool = Depends(verify_master_admin)):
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
    new_ban = row["can_ban_keys"] if req_data.can_ban_keys is None else int(req_data.can_ban_keys)
    new_act = row["is_active"] if req_data.is_active is None else int(req_data.is_active)

    cur.execute("""
        UPDATE resellers 
        SET balance_keys = ?, is_unlimited = ?, can_reset_hwid = ?, can_ban_keys = ?, is_active = ?
        WHERE id = ?
    """, (new_bal, new_unlim, new_reset, new_ban, new_act, req_data.reseller_id))
    con.commit()
    con.close()
    return {"status": "success", "message": f"reseller {req_data.reseller_id} updated"}

@router.post("/resellers/delete")
def admin_delete_reseller(req_data: AdminDeleteResellerRequets, _: bool = Depends(verify_master_admin)):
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
    return {"status": "success", "message": f"reseller {row['reseller_name']} deleted", "keys_action": keys_action}

@router.get("/resellers/list")
def admin_list_resellers(_: bool = Depends(verify_master_admin)):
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
            "token_secret": r["token_secret"],
            "balance_keys": r["balance_keys"],
            "is_unlimited": bool(r["is_unlimited"]),
            "can_reset_hwid": bool(r["can_reset_hwid"]),
            "can_ban_keys": bool(r["can_ban_keys"]),
            "is_active": bool(r["is_active"]),
            "total_keys_created": keys_count
        })
    con.close()
    return {"status": "success", "count": len(resellers), "resellers": resellers}

@router.post("/keys/create")
def admin_create_key(req_data: AdminCreateKeyRequets, _: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    rand_a = secrets.token_hex(4).upper()
    rand_b = secrets.token_hex(4).upper()
    gen_key = f"TENZO-{rand_a}-{rand_b}"
    expirty = curret_time + (req_data.duration_days * 86400)

    con = get_db_conection()
    cur = con.cursor()
    cur.execute("""
        INSERT INTO licesnes (licesne_key, reseller_id, user_label, hwid_val, status, expirty_timestamp, max_hwid_resets, hwid_resets_used, created_at)
        VALUES (?, ?, ?, NULL, 'active', ?, ?, 0, ?)
    """, (gen_key, req_data.reseller_id, req_data.user_label, expirty, req_data.max_resets, curret_time))
    con.commit()
    con.close()
    return {
        "status": "success",
        "licesne_key": gen_key,
        "reseller_id": req_data.reseller_id,
        "expirty_timestamp": expirty,
        "duration_days": req_data.duration_days
    }

@router.post("/keys/reset_hwid")
def admin_reset_hwid(req_data: AdminResetHwidRequets, _: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="key not found")

    cur.execute("UPDATE licesnes SET hwid_val = NULL WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('admin', ?, ?, 'admin_reset_hwid', ?)
    """, (req_data.licesne_key.strip(), row["hwid_val"], curret_time))
    con.commit()
    con.close()
    return {"status": "success", "message": f"hwid cleared for {req_data.licesne_key}"}

@router.post("/keys/ban")
def admin_ban_key(req_data: AdminBanKeyRequets, _: bool = Depends(verify_master_admin)):
    st = "banned" if req_data.ban else "active"
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("UPDATE licesnes SET status = ? WHERE licesne_key = ?", (st, req_data.licesne_key.strip()))
    if req_data.ban:
        cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    con.commit()
    con.close()
    return {"status": "success", "licesne_key": req_data.licesne_key, "status": st}

@router.post("/keys/extend")
def admin_extend_key(req_data: AdminExtendKeyRequets, _: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="key not found")

    base = max(row["expirty_timestamp"], curret_time)
    new_exp = base + (req_data.extra_days * 86400)
    cur.execute("UPDATE licesnes SET expirty_timestamp = ?, status = 'active' WHERE licesne_key = ?", 
                (new_exp, req_data.licesne_key.strip()))
    con.commit()
    con.close()
    return {"status": "success", "new_expirty_timestamp": new_exp}

@router.get("/keys/list")
def admin_list_keys(_: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes ORDER BY created_at DESC")
    rows = cur.fetchall()
    keys_list = []
    for r in rows:
        keys_list.append({
            "licesne_key": r["licesne_key"],
            "reseller_id": r["reseller_id"],
            "user_label": r["user_label"],
            "hwid_val": r["hwid_val"],
            "status": r["status"],
            "expirty_timestamp": r["expirty_timestamp"],
            "is_expirted": curret_time > r["expirty_timestamp"],
            "resets_used": r["hwid_resets_used"],
            "max_resets": r["max_hwid_resets"]
        })
    con.close()
    return {"status": "success", "count": len(keys_list), "keys": keys_list}

@router.get("/stats")
def admin_stats(_: bool = Depends(verify_master_admin)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT COUNT(*) FROM licesnes")
    tot_keys = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM licesnes WHERE status = 'active' AND expirty_timestamp > ?", (curret_time,))
    actv_keys = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM resellers")
    tot_resellers = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM sesions WHERE is_active = 1 AND expirty_timestamp > ?", (curret_time,))
    online_sessions = cur.fetchone()[0]
    con.close()
    return {
        "status": "success",
        "total_keys": tot_keys,
        "active_valid_keys": actv_keys,
        "total_resellers": tot_resellers,
        "online_sessions": online_sessions
    }

@router.get("/audit_logs")
def admin_audit_logs(limit: int = 100, _: bool = Depends(verify_master_admin)):
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM audit_loggs ORDER BY timestamp DESC LIMIT ?", (limit,))
    rows = cur.fetchall()
    logs = [dict(r) for r in rows]
    con.close()
    return {"status": "success", "count": len(logs), "logs": logs}


import time
import secrets
from typing import Optional
from fastapi import APIRouter, Header, HTTPException, Depends, Body
from core.database import get_db_conection
from models.schemas import ResellerGenerateKeyRequets, ResellerResetHwidRequets, ResellerBanKeyRequets

router = APIRouter(prefix="/api/v1/reseller", tags=["Reseller"])

def get_current_reseller(x_reseller_token: Optional[str] = Header(None)):
    if not x_reseller_token:
        raise HTTPException(status_code=401, detail="missing reseller token")
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM resellers WHERE token_secret = ?", (x_reseller_token.strip(),))
    reseller = cur.fetchone()
    con.close()
    if not reseller:
        raise HTTPException(status_code=401, detail="invalid reseller token")
    if reseller["is_active"] != 1:
        raise HTTPException(status_code=403, detail="reseller account is deactivated")
    return dict(reseller)

@router.get("/me")
def reseller_me(reseller: dict = Depends(get_current_reseller)):
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ?", (reseller["id"],))
    tot_created = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM licesnes WHERE reseller_id = ? AND status = 'active' AND expirty_timestamp > ?", 
                (reseller["id"], int(time.time())))
    actv_keys = cur.fetchone()[0]
    con.close()

    return {
        "status": "success",
        "reseller_name": reseller["reseller_name"],
        "balance_keys": reseller["balance_keys"],
        "is_unlimited": bool(reseller["is_unlimited"]),
        "can_reset_hwid": bool(reseller["can_reset_hwid"]),
        "can_ban_keys": bool(reseller["can_ban_keys"]),
        "total_keys_created": tot_created,
        "active_valid_keys": actv_keys,
        "custom_banner_url": reseller.get("custom_banner_url", ""),
        "custom_banner_link": reseller.get("custom_banner_link", "https://www.youtube.com/@TenzoXCODE")
    }

@router.post("/banner")
def reseller_update_banner(banner_url: str = Body(None, embed=True), banner_link: str = Body(None, embed=True), reseller: dict = Depends(get_current_reseller)):
    con = get_db_conection()
    cur = con.cursor()
    b_url = banner_url.strip() if banner_url else ""
    b_link = banner_link.strip() if banner_link else "https://www.youtube.com/@TenzoXCODE"
    cur.execute("UPDATE resellers SET custom_banner_url = ?, custom_banner_link = ? WHERE id = ?", (b_url, b_link, reseller["id"]))
    con.commit()
    con.close()
    return {"status": "success", "custom_banner_url": b_url, "custom_banner_link": b_link}

@router.post("/generate_key")
def reseller_generate_key(req_data: ResellerGenerateKeyRequets, reseller: dict = Depends(get_current_reseller)):
    curret_time = int(time.time())

    con = get_db_conection()
    cur = con.cursor()

    if not reseller["is_unlimited"]:
        cur.execute("UPDATE resellers SET balance_keys = balance_keys - 1 WHERE id = ? AND balance_keys > 0", (reseller["id"],))
        if cur.rowcount == 0:
            con.close()
            raise HTTPException(status_code=403, detail="key generation quota reached contact master admin")

    rand_a = secrets.token_hex(4).upper()
    rand_b = secrets.token_hex(4).upper()
    generated_key = f"TENZO-{rand_a}-{rand_b}"
    expirty = curret_time + (req_data.duration_days * 86400)

    cur.execute("""
        INSERT INTO licesnes (licesne_key, reseller_id, user_label, hwid_val, status, expirty_timestamp, max_hwid_resets, hwid_resets_used, created_at)
        VALUES (?, ?, ?, NULL, 'active', ?, ?, 0, ?)
    """, (generated_key, reseller["id"], req_data.user_label, expirty, req_data.max_resets, curret_time))

    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, NULL, 'reseller_create_key', ?)
    """, (reseller["reseller_name"], generated_key, curret_time))

    con.commit()
    con.close()

    remianing = "unlimited" if reseller["is_unlimited"] else reseller["balance_keys"] - 1
    return {
        "status": "success",
        "licesne_key": generated_key,
        "user_label": req_data.user_label,
        "duration_days": req_data.duration_days,
        "expirty_timestamp": expirty,
        "balance_remaining": remianing
    }

@router.post("/reset_hwid")
def reseller_reset_hwid(req_data: ResellerResetHwidRequets, reseller: dict = Depends(get_current_reseller)):
    if not reseller["can_reset_hwid"]:
        raise HTTPException(status_code=403, detail="you do not have permission to reset hwid")

    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ? AND reseller_id = ?", 
                (req_data.licesne_key.strip(), reseller["id"]))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="key not found or does not belong to you")

    cur.execute("UPDATE licesnes SET hwid_val = NULL WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES (?, ?, ?, 'reseller_reset_hwid', ?)
    """, (reseller["reseller_name"], req_data.licesne_key.strip(), row["hwid_val"], curret_time))

    con.commit()
    con.close()
    return {"status": "success", "message": f"hwid cleared for {req_data.licesne_key}"}

@router.post("/ban_key")
def reseller_ban_key(req_data: ResellerBanKeyRequets, reseller: dict = Depends(get_current_reseller)):
    if not reseller["can_ban_keys"]:
        raise HTTPException(status_code=403, detail="you do not have permission to ban keys")

    status_target = "banned" if req_data.ban else "active"
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ? AND reseller_id = ?", 
                (req_data.licesne_key.strip(), reseller["id"]))
    row = cur.fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="key not found or not owned by you")

    cur.execute("UPDATE licesnes SET status = ? WHERE licesne_key = ?", (status_target, req_data.licesne_key.strip()))
    if req_data.ban:
        cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    con.commit()
    con.close()
    return {"status": "success", "licesne_key": req_data.licesne_key, "status": status_target}

@router.get("/list_keys")
def reseller_list_keys(reseller: dict = Depends(get_current_reseller)):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM licesnes WHERE reseller_id = ? ORDER BY created_at DESC", (reseller["id"],))
    rows = cur.fetchall()
    results = []
    for r in rows:
        results.append({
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
    return {"status": "success", "count": len(results), "keys": results}

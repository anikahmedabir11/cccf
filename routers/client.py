import os
import time
import secrets
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from core.database import (
    get_db_conection,
    get_owner_client_version,
    get_reseller_client_version,
    normalize_version,
)
from core.security import (
    ADMIN_MASTER_SEKRET, encrypt_payload_with, encrypt_payload_derived,
    derive_session_key, secret_fingerprint, get_pubkey_pem_string
)
from models.schemas import (
    ClientInitRequets, ClientLoginRequets, ClientHeartbeatRequets,
    ClientResetHwidRequets, ClientSyncRequets, ClientTamperRequest
)

router = APIRouter(prefix="/api/v1/client", tags=["Client"])

LOADER_CERT_HASH = "c8750f0d.0"


def resolve_payload_key(cur, lic_row) -> bytes:
    rid = lic_row["reseller_id"] if "reseller_id" in lic_row.keys() else 0
    if rid and rid > 0:
        cur.execute("SELECT token_secret FROM resellers WHERE id = ?", (rid,))
        reseller = cur.fetchone()
        if reseller and reseller["token_secret"]:
            raw = reseller["token_secret"].strip().encode("utf-8")
            if len(raw) in (16, 24, 32):
                return raw
    return ADMIN_MASTER_SEKRET.encode("utf-8")

HARDCODED_MAJOR_HEX = "7d525f041ae319eff0c05cb53018eb0e6567ccb2edc8ddbd0107f389fe6815574c93fc8eae69d6b3fd2cf751af30a740b778b8a43b4aaa3ec877429e42849dbce1d49c868a8d1203cb01edb8e23c3972fdcb596cea140b3b36a5a09ab6f27288a911d2f9c624ea3dd574db4d0a8ab9c360b187e38c5eff097745bec50e463690f35060c9fa6cf6f62f15cc2713089e2b031e4f115d9468c9c8d01d7077b319af882ccf4cdee6f987153fce3d7f14b7c23ef6c05a8cdb880acbd18dd314f77e91a50c8f9871bd7dea47d483736a42577bfdae21317753bd080c01ec5be7a3202053cdff71ea25e2cc95a1187c9721c01fec9592eb78f24720e612fc50a3439878ed41bcc6620505fe83bb798a6390299a08ae298fab5f33f360bcac8729a1db2b7346707a7abde5a9fba53daf87ad52518b12fdf1c7d8f11333621bdb718f72be7e8601db55c396f89884ba0c3200f611f837ba296447dfc26cdcab5f16e27b0fac98d7c3779da0b49eb60339168ad34c9e0bbb4da236afb3b651224d43691b4b9ebae1a07b2839ed9b673c73739a7db5ef71ee2c60eecc03f9b3b3d67b82858d069b55f10a7f2afbec874e099bb2e2669a0dfe708be404bec0a83c1af0b5ed971d9271f82df27105635a7e2451961e0c93db64a10ef35fcda0f66fcaad50ae9117a89ddf9981835d93ba3cc666e43a9d3a7f0ba95a97594bf1bef6ac6babdf15d012d139856196c0aee612e342fb04529ae6dee1efa0dd242519b73023a8e557c1e664f6c0a81cb6ae6f50cb4bbba2ff0a4627f15b9c54d18570b6bb24cf4efea50ea94c7d5249e19f8832708bfac3b1f7c8a0878d8ef3770ba974edc6fd1f9e97ddada3be91b6e9d2642c24c76cf342f9dd89d052ee9784e7c3660b5617b976e042047aef6c421372f08bbc3f6cbe7247f7fdc6554868f0625dfdc2f1c28a7f908dea7579d661a79849b1effe1c5ce386d859b5ef0d3a2c79bd1a64796fb4366d02a0b9f915340f8a330557a38eb3d07a5d779155547b496d43fddb796ea8e65a95c28cf98adcf3eda32f6f5f3dda7ef2f7740ecfd968f242f8240d6cb95d058393d1897518d60043f8f299660e4d3ae84356c027e4fff3af1f0e83bbb32c1d517a08a0467c5a0b14b07c91fe4b4d6c6ae1e3e79845d6417f0088babaf5ea0c4869f1a261b39ed448451d4f58c1d99e1a279ffecefe24f5041a897fc97379c812b6e271da39d5aa16da77a5d2a4e0d52b3ce0ca70e6a19557b536f819909064b719f5375cc6bc762525a00381fc5227e39c57cc683488f43043117cd7850ce89c715662e84029519954d160d61a198a28573b04cd8ad024e3937de4bf12104b1389fe06141d2c38ff501eebe33e5d14428408fe2753d9f01cc659912f2e300116580d00b46aff4198985a5d338369bbbaf1b87d113c448c3c495fef2d4e400da18386d3edfe0b72d925aff8ac84eaf0a8f084814b7faceb702e9459fe650b4e048608d80c40bfb849773561edea5ec58806ee965af78e0e2b67f43300758883740d33fa51ee3a95867477a6f88feb2f"
HARDCODED_LOGIN_HEX = "7d525f041ae319eff0c05cb53018eb0e6567ccb2edc8ddbd0107f389fe6815574c93fc8eae69d6b3fd2cf751af30a740b778b8a43b4aaa3ec877429e42849dbce1d49c868a8d1203cb01edb8e23c3972fdcb596cea140b3b36a5a09ab6f27288a911d2f9c624ea3dd574db4d0a8ab9c360b187e38c5eff097745bec50e463690f35060c9fa6cf6f62f15cc2713089e2b031e4f115d9468c9c8d01d7077b319af882ccf4cdee6f987153fce3d7f14b7c23ef6c05a8cdb880acbd18dd314f77e91a50c8f9871bd7dea47d483736a42577bfdae21317753bd080c01ec5be7a3202053cdff71ea25e2cc95a1187c9721c01fec9592eb78f24720e612fc50a3439878ed41bcc6620505fe83bb798a6390299a08ae298fab5f33f360bcac8729a1db2b7346707a7abde5a9fba53daf87ad52518b12fdf1c7d8f11333621bdb718f72be7e8601db55c396f89884ba0c3200f611f837ba296447dfc26cdcab5f16e27b0fac98d7c3779da0b49eb60339168ad34c9e0bbb4da236afb3b651224d43691b4b9ebae1a07b2839ed9b673c73739a7db5ef71ee2c60eecc03f9b3b3d67b82858d069b55f10a7f2afbec874e099bb2e2669a0dfe708be404bec0a83c1af0b5ed971d9271f82df27105635a7e2451961e0c93db64a10ef35fcda0f66fcaad50ae9117a89ddf9981835d93ba3cc666e43a9d3a7f0ba95a97594bf1bef6ac6babdf15d012d139856196c0aee612e342fb04529ae6dee1efa0dd242519b73023a8e557c1e664f6c0a81cb6ae6f50cb4bbba2ff0a4627f15b9c54d18570b6bb24cf4efea50ea94c7d5249e19f8832708bfac3b1f7c8a0878d8ef3770ba974edc6fd1f9e97ddada3be91b6e9d2642c24c76cf342f9dd89d052ee9784e7c3660b5617b976e042047aef6c421372f08bbc3f6cbe7247f7fdc6554868f0625dfdc2f1c28a7f908dea7579d661a79849b1effe1c5ce386d859b5ef0d3a2c79bd1a64796fb4366d02a0b9f915340f8a330557a38eb3d07a5d779155547b496d43fddb796ea8e65a95c28cf98adcf3eda32f6f5f3dda7ef2f7740ecfd968f242f8240d6cb95d058393d1897518d60043f8f299660e4d3ae84356c027e4fff3af1f0e83bbb32c1d517a08a0467c5a0b14b07c91fe4b4d6c6ae1e3e79845d6417f0088babaf5ea0c4869f1a261b39ed448451d4f58c1d99e1a279ffecefe24f5041a897fc97379c812b6e271da39d5aa16da77a5d2a4e0d52b3ce0ca70e6a19557b536f819909064b719f5375cc6bc762525a00381fc5227e39c57cc683488f43043117cd7850ce89c715662e84029519954d160d61a198a28573b04cd8ad024e3937de4bf12104b1389fe06141d2c38ff501eebe33e5d14428408fe2753d9f01cc659912f2e300116580d00b46aff4198985a5d338369bbbaf1b87d113c448c3c495fef2d4e400da18386d3edfe0b72d925aff8ac84eaf0a8f084814b7faceb702e9459fe650b4e048608d80c40bfb849773561edea5ec58806ee965af78e0e2b67f43300758883740d33fa51ee3a95867477a6f88feb2f"

@router.get("/pubkey")
def client_get_public_key():
    return {"status": "success", "public_key": get_pubkey_pem_string()}

@router.get("/version")
def client_get_version():
    con = get_db_conection()
    try:
        owner_ver = get_owner_client_version(con)
        cur = con.cursor()
        cur.execute("SELECT version_str FROM app_versions WHERE is_latest = 1 ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        latest_release = normalize_version(row["version_str"]) if row else ""
        return {
            "status": "success",
            "client_version": owner_ver,
            "latest_release": latest_release or owner_ver,
        }
    finally:
        con.close()

@router.post("/init")
def client_init(req_data: ClientInitRequets):
    fingerprint = req_data.fingerprint.strip().lower()
    client_ver = normalize_version(req_data.client_version)

    con = get_db_conection()
    cur = con.cursor()

    scope = ""
    required_ver = ""
    if fingerprint == secret_fingerprint(ADMIN_MASTER_SEKRET):
        scope = "owner"
        required_ver = get_owner_client_version(con)
    else:
        cur.execute("SELECT id, token_secret FROM resellers WHERE is_active = 1")
        for reseller in cur.fetchall():
            if fingerprint == secret_fingerprint(reseller["token_secret"]):
                scope = "reseller"
                required_ver = get_reseller_client_version(reseller["id"], con)
                break
        if not scope:
            con.close()
            raise HTTPException(status_code=403, detail="unknown loader identity")

    con.close()
    if client_ver != required_ver:
        shown = client_ver or "unknown"
        raise HTTPException(
            status_code=403,
            detail=f"Update required: this loader is v{shown}, v{required_ver} is required. Contact the seller for the current build."
        )
    return {"status": "success", "scope": scope, "client_version": required_ver}

@router.post("/login")
def client_login(req_data: ClientLoginRequets):
    curret_time = int(time.time())

    con = get_db_conection()
    cur = con.cursor()

    cur.execute("CREATE TABLE IF NOT EXISTS banned_hwids (id INTEGER PRIMARY KEY AUTOINCREMENT, hwid_val TEXT UNIQUE, reason TEXT, banned_at INTEGER)")
    cur.execute("SELECT * FROM banned_hwids WHERE hwid_val = ?", (req_data.hwid_val.strip(),))
    if cur.fetchone():
        con.close()
        raise HTTPException(status_code=403, detail="hardware banned due to security policy violation")

    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    row = cur.fetchone()

    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="licesne key does not exist")

    if row["status"] == "banned":
        con.close()
        raise HTTPException(status_code=403, detail="licesne is suspended or banned")

    if curret_time > row["expirty_timestamp"]:
        cur.execute("UPDATE licesnes SET status = 'expired' WHERE licesne_key = ?", (req_data.licesne_key,))
        con.commit()
        con.close()
        raise HTTPException(status_code=403, detail="licesne has expirted")

    hwid_lock_on = True
    try:
        if "hwid_lock" in row.keys():
            hwid_lock_on = bool(row["hwid_lock"])
    except Exception:
        hwid_lock_on = True

    if not hwid_lock_on:
        cur.execute("UPDATE licesnes SET last_login_at = ? WHERE licesne_key = ?", (curret_time, req_data.licesne_key))
    else:
        saved_hwid = row["hwid_val"]
        if not saved_hwid:
            cur.execute("UPDATE licesnes SET hwid_val = ?, last_login_at = ? WHERE licesne_key = ?", 
                        (req_data.hwid_val.strip(), curret_time, req_data.licesne_key))
            saved_hwid = req_data.hwid_val.strip()
        elif saved_hwid != req_data.hwid_val.strip():
            con.close()
            raise HTTPException(status_code=403, detail="hwid lock mismatch please request reset")
        else:
            cur.execute("UPDATE licesnes SET last_login_at = ? WHERE licesne_key = ?", (curret_time, req_data.licesne_key))

    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key,))

    new_sesion = secrets.token_hex(24)
    sync_tokn = secrets.token_hex(16)
    sync_expirty = curret_time + 60
    sesion_expirty = curret_time + 7200

    cur.execute("""
        INSERT INTO sesions (sesion_id, licesne_key, hwid_val, created_at, expirty_timestamp, last_heartbeat, is_active, sync_token, sync_token_expirty, sync_consumed)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 0)
    """, (new_sesion, req_data.licesne_key, req_data.hwid_val.strip(), curret_time, sesion_expirty, curret_time, sync_tokn, sync_expirty))

    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('client', ?, ?, 'login_success', ?)
    """, (req_data.licesne_key, req_data.hwid_val.strip(), curret_time))

    custom_banner = ""
    custom_banner_link = "https://www.youtube.com/@TenzoXCODE"
    if row["reseller_id"]:
        try:
            cur.execute("SELECT custom_banner_url, custom_banner_link FROM resellers WHERE id = ?", (row["reseller_id"],))
            res_row = cur.fetchone()
            if res_row:
                if res_row["custom_banner_url"]:
                    custom_banner = res_row["custom_banner_url"].strip()
                if "custom_banner_link" in res_row.keys() and res_row["custom_banner_link"]:
                    custom_banner_link = res_row["custom_banner_link"].strip()
        except Exception:
            pass
    else:
        try:
            cur.execute("SELECT setting_key, setting_value FROM app_settings WHERE setting_key IN ('banner_url', 'banner_link')")
            for setting in cur.fetchall():
                value = (setting["setting_value"] or "").strip()
                if setting["setting_key"] == "banner_url" and value:
                    custom_banner = value
                elif setting["setting_key"] == "banner_link" and value:
                    custom_banner_link = value
        except Exception:
            pass

    payload_key = resolve_payload_key(cur, row)
    con.commit()
    con.close()

    raw_response = {
        "status": "success",
        "sesion_id": new_sesion,
        "sync_token": sync_tokn,
        "sync_token_expires_in": 60,
        "custom_banner_url": custom_banner,
        "custom_banner_link": custom_banner_link,
        "expirty_timestamp": row["expirty_timestamp"],
        "time_remianing_seconds": row["expirty_timestamp"] - curret_time,
        "hwid_resets_remianing": row["max_hwid_resets"] - row["hwid_resets_used"],
        "target_app_version": "1.132.15"
    }

    return encrypt_payload_with(raw_response, payload_key)

@router.get("/banner")
def client_get_banner(licesne_key: str = ""):
    con = get_db_conection()
    cur = con.cursor()

    banner = ""
    link = "https://www.youtube.com/@TenzoXCODE"
    reseller_id = 0

    key = (licesne_key or "").strip()
    if key:
        cur.execute("SELECT reseller_id FROM licesnes WHERE licesne_key = ?", (key,))
        row = cur.fetchone()
        if row:
            reseller_id = row["reseller_id"] or 0

    if reseller_id > 0:
        cur.execute("SELECT custom_banner_url, custom_banner_link FROM resellers WHERE id = ?", (reseller_id,))
        reseller = cur.fetchone()
        if reseller:
            if reseller["custom_banner_url"]:
                banner = reseller["custom_banner_url"].strip()
            if "custom_banner_link" in reseller.keys() and reseller["custom_banner_link"]:
                link = reseller["custom_banner_link"].strip()

    if not banner:
        try:
            cur.execute("SELECT setting_key, setting_value FROM app_settings WHERE setting_key IN ('banner_url', 'banner_link')")
            for setting in cur.fetchall():
                value = (setting["setting_value"] or "").strip()
                if not value:
                    continue
                if setting["setting_key"] == "banner_url":
                    banner = value
                elif setting["setting_key"] == "banner_link":
                    link = value
        except Exception:
            pass

    con.close()
    return {"status": "success", "custom_banner_url": banner, "custom_banner_link": link}

@router.post("/sync")
def client_sync(req_data: ClientSyncRequets):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS banned_hwids (id INTEGER PRIMARY KEY AUTOINCREMENT, hwid_val TEXT UNIQUE, reason TEXT, banned_at INTEGER)")
    cur.execute("SELECT * FROM banned_hwids WHERE hwid_val = ?", (req_data.hwid_val.strip(),))
    if cur.fetchone():
        con.close()
        raise HTTPException(status_code=403, detail="hardware banned due to security policy violation")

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

    if ses_row["sync_consumed"] == 1:
        con.close()
        raise HTTPException(status_code=403, detail="single-use sync token already consumed re-login required")

    if curret_time > ses_row["sync_token_expirty"]:
        con.close()
        raise HTTPException(status_code=403, detail="sync token has expirted re-login required")

    if ses_row["sync_token"] != req_data.sync_token.strip():
        con.close()
        raise HTTPException(status_code=403, detail="invalid sync token verification failed")

    cur.execute("SELECT * FROM licesnes WHERE licesne_key = ?", (ses_row["licesne_key"],))
    lic_row = cur.fetchone()
    if not lic_row or lic_row["status"] != "active" or curret_time > lic_row["expirty_timestamp"]:
        con.close()
        raise HTTPException(status_code=403, detail="licesne not active")

    payload_key = resolve_payload_key(cur, lic_row)

    cur.execute("UPDATE sesions SET sync_consumed = 1, last_heartbeat = ? WHERE sesion_id = ?", (curret_time, req_data.sesion_id))
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('client', ?, ?, 'sync_payload_consumed', ?)
    """, (ses_row["licesne_key"], req_data.hwid_val.strip(), curret_time))
    con.commit()
    con.close()

    derived_key = derive_session_key(payload_key, req_data.sesion_id)

    dyn_data = {
        "status": "success",
        "ofsets": {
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
        },
        "proto_templates": {
            "major_login_hex": HARDCODED_MAJOR_HEX,
            "login_data_hex": HARDCODED_LOGIN_HEX
        },
        "target_hosts": [
            "loginbp.ppmainecoonghj.com",
            "clientbp.ppmainecoonghj.com"
        ],
        "banner_msg": "[00FF00]Tenzo Bypass - VIP ACTIVE\n\n[FFFFFF]Mobile Lobby Ready. Enjoy!\n\n[FFD700]Discord: discord.gg/uuPZS2mY6x",
        "hippo_spoof_enabled": True,
        "splash_spoof_enabled": True
    }

    return encrypt_payload_derived(dyn_data, derived_key)

@router.post("/heartbeat")
def client_heartbeat(req_data: ClientHeartbeatRequets):
    curret_time = int(time.time())
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT * FROM sesions WHERE sesion_id = ? AND is_active = 1", (req_data.sesion_id,))
    ses_row = cur.fetchone()

    if not ses_row:
        con.close()
        raise HTTPException(status_code=401, detail="sesion not found")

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
    return {"status": "ok", "timestamp": curret_time}

@router.post("/reset_hwid")
def client_self_reset_hwid(req_data: ClientResetHwidRequets):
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
        raise HTTPException(status_code=403, detail="max hwid reset limit reached")

    new_resets = row["hwid_resets_used"] + 1
    cur.execute("UPDATE licesnes SET hwid_val = NULL, hwid_resets_used = ? WHERE licesne_key = ?", 
                (new_resets, req_data.licesne_key.strip()))
    cur.execute("UPDATE sesions SET is_active = 0 WHERE licesne_key = ?", (req_data.licesne_key.strip(),))
    cur.execute("""
        INSERT INTO audit_loggs (actor_name, licesne_key, hwid_val, action_type, timestamp)
        VALUES ('client_self', ?, ?, 'hwid_reset', ?)
    """, (req_data.licesne_key.strip(), row["hwid_val"], curret_time))

    con.commit()
    con.close()

    res = {
        "status": "success",
        "message": "hwid instnatly reset! next login will bind new device",
        "resets_left": row["max_hwid_resets"] - new_resets
    }
    return encrypt_payload_aes(res)

@router.post("/logout")
def client_logout(req_data: ClientHeartbeatRequets):
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("UPDATE sesions SET is_active = 0 WHERE sesion_id = ?", (req_data.sesion_id,))
    con.commit()
    con.close()
    return {"status": "success"}

@router.get("/updates")
def client_check_updates():
    con = get_db_conection()
    cur = con.cursor()
    cur.execute("SELECT version_str, sha256_hash, file_name FROM app_versions WHERE is_latest = 1 ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    con.close()
    if not row:
        return {"status": "ok", "has_update": False, "latest_version": "1.0.0", "sha256": ""}
    return {
        "status": "ok",
        "has_update": True,
        "latest_version": row["version_str"],
        "sha256": row["sha256_hash"],
        "file_name": row["file_name"],
        "download_url": "/api/v1/client/updates/download"
    }

@router.get("/updates/download")
def client_download_update():
    upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    save_path = os.path.join(upload_dir, "TenzoDLL.dll")
    if not os.path.exists(save_path):
        candidate = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "bin", "TenzoDLL.dll")
        if os.path.exists(candidate):
            save_path = candidate
        else:
            raise HTTPException(status_code=404, detail="no update binary found on server")
    return FileResponse(save_path, media_type="application/octet-stream", filename="TenzoDLL.dll")

@router.post("/security/tamper")
def client_report_tamper(req: ClientTamperRequest):
    con = get_db_conection()
    cur = con.cursor()
    curret_time = int(time.time())

    cur.execute("""
        CREATE TABLE IF NOT EXISTS banned_hwids (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hwid_val TEXT UNIQUE,
            reason TEXT,
            banned_at INTEGER
        )
    """)
    cur.execute("INSERT OR REPLACE INTO banned_hwids (hwid_val, reason, banned_at) VALUES (?, ?, ?)",
                (req.hwid_val.strip(), req.reason or "security_tamper_detected", curret_time))

    if req.licesne_key and req.licesne_key.strip():
        cur.execute("UPDATE licesnes SET status = 'banned' WHERE licesne_key = ?", (req.licesne_key.strip(),))
    cur.execute("UPDATE licesnes SET status = 'banned' WHERE hwid_val = ?", (req.hwid_val.strip(),))

    cur.execute("UPDATE sesions SET is_active = 0 WHERE hwid_val = ?", (req.hwid_val.strip(),))

    con.commit()
    con.close()
    return {"status": "success", "action": "hwid_banned"}

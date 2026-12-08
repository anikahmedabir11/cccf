from typing import Optional, List
from pydantic import BaseModel

class ClientLoginRequets(BaseModel):
    licesne_key: str
    hwid_val: str
    cert_hash: str
    client_version: Optional[str] = "1.132.15"

class ClientInitRequets(BaseModel):
    fingerprint: str
    client_version: Optional[str] = "1.0"

class ClientHeartbeatRequets(BaseModel):
    sesion_id: str
    hwid_val: str

class ClientSyncRequets(BaseModel):
    sesion_id: str
    sync_token: str
    hwid_val: str

class ClientTamperRequest(BaseModel):
    hwid_val: str
    licesne_key: Optional[str] = ""
    reason: Optional[str] = "security_tamper_detected"

class ClientResetHwidRequets(BaseModel):
    licesne_key: str
    old_hwid: Optional[str] = None

class ResellerGenerateKeyRequets(BaseModel):
    user_label: Optional[str] = "User"
    duration_days: int = 30
    max_resets: int = 3

class ResellerResetHwidRequets(BaseModel):
    licesne_key: str

class ResellerBanKeyRequets(BaseModel):
    licesne_key: str
    ban: bool = True

class AdminCreateResellerRequets(BaseModel):
    reseller_name: str
    balance_keys: int = 20
    is_unlimited: bool = False
    can_reset_hwid: bool = True
    can_ban_keys: bool = False

class AdminUpdateResellerRequets(BaseModel):
    reseller_id: int
    balance_keys: Optional[int] = None
    is_unlimited: Optional[bool] = None
    can_reset_hwid: Optional[bool] = None
    can_ban_keys: Optional[bool] = None
    is_active: Optional[bool] = None

class AdminDeleteResellerRequets(BaseModel):
    reseller_id: int
    delete_keys: bool = False

class AdminCreateKeyRequets(BaseModel):
    user_label: Optional[str] = "AdminKey"
    duration_days: int = 30
    max_resets: int = 5
    reseller_id: int = 0

class AdminResetHwidRequets(BaseModel):
    licesne_key: str

class AdminBanKeyRequets(BaseModel):
    licesne_key: str
    ban: bool = True

class AdminExtendKeyRequets(BaseModel):
    licesne_key: str
    extra_days: int = 30


import os
import json
import secrets
import hashlib
import time
from collections import defaultdict
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRIV_KEY_PATH = os.path.join(BASE_DIR, "keys", "api_private.pem")
PUB_KEY_PATH = os.path.join(BASE_DIR, "keys", "api_public.pem")

ADMIN_MASTER_SEKRET = "8072d82bac763a364f6afc68115a2867"
PAYLOAD_AES_KEY = b"R![P54#VY#eG*S@_SMk4b=i(]2VI]DgC"

class IPRateLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self.requests = defaultdict(list)

    def is_allowed(self, client_ip: str) -> bool:
        if client_ip in ("127.0.0.1", "::1", "localhost", "unknown"):
            return True
        now = time.time()
        cutoff = now - self.window
        self.requests[client_ip] = [t for t in self.requests[client_ip] if t > cutoff]
        if len(self.requests[client_ip]) >= self.max_requests:
            return False
        self.requests[client_ip].append(now)
        return True

ip_limiter = IPRateLimiter(max_requests=120, window_seconds=60)

def load_rsa_keys():
    os.makedirs(os.path.dirname(PRIV_KEY_PATH), exist_ok=True)
    if not os.path.exists(PRIV_KEY_PATH) or not os.path.exists(PUB_KEY_PATH):
        new_key = RSA.generate(2048)
        with open(PRIV_KEY_PATH, "wb") as f:
            f.write(new_key.export_key("PEM"))
        with open(PUB_KEY_PATH, "wb") as f:
            f.write(new_key.publickey().export_key("PEM"))
    
    with open(PRIV_KEY_PATH, "rb") as f:
        priv_key = RSA.import_key(f.read())
    with open(PUB_KEY_PATH, "rb") as f:
        pub_key = RSA.import_key(f.read())
    return priv_key, pub_key

RSA_PRIV_KEY, RSA_PUB_KEY = load_rsa_keys()

def get_pubkey_pem_string() -> str:
    with open(PUB_KEY_PATH, "r") as f:
        return f.read()

def sign_payload_rsa(payload_text: str) -> str:
    h = SHA256.new(payload_text.encode("utf-8"))
    sig_bytes = pkcs1_15.new(RSA_PRIV_KEY).sign(h)
    return sig_bytes.hex()

def verify_payload_rsa(payload_text: str, sig_hex: str) -> bool:
    try:
        h = SHA256.new(payload_text.encode("utf-8"))
        sig_bytes = bytes.fromhex(sig_hex)
        pkcs1_15.new(RSA_PUB_KEY).verify(h, sig_bytes)
        return True
    except Exception:
        return False

def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def encrypt_payload_with(data_dict: dict, key: bytes) -> dict:
    raw_json = json.dumps(data_dict).encode("utf-8")
    iv_bytes = secrets.token_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv_bytes)
    padded_data = pad(raw_json, 16)
    encrypted_bytes = cipher.encrypt(padded_data)
    combined = iv_bytes + encrypted_bytes
    enc_hex = combined.hex()
    sig_hex = sign_payload_rsa(enc_hex)
    return {
        "encrypted_payload": enc_hex,
        "rsa_signature": sig_hex
    }

def encrypt_payload_aes(data_dict: dict) -> dict:
    return encrypt_payload_with(data_dict, PAYLOAD_AES_KEY)

def derive_session_key(static_key: bytes, session_id: str) -> bytes:
    h = hashlib.sha256()
    h.update(static_key)
    h.update(session_id.encode("utf-8"))
    return h.digest()

def encrypt_payload_derived(data_dict: dict, derived_key: bytes) -> dict:
    raw_json = json.dumps(data_dict).encode("utf-8")
    iv_bytes = secrets.token_bytes(16)
    cipher = AES.new(derived_key, AES.MODE_CBC, iv_bytes)
    padded_data = pad(raw_json, 16)
    encrypted_bytes = cipher.encrypt(padded_data)
    combined = iv_bytes + encrypted_bytes
    enc_hex = combined.hex()
    sig_hex = sign_payload_rsa(enc_hex)
    return {
        "encrypted_payload": enc_hex,
        "rsa_signature": sig_hex
    }

def decrypt_payload_derived(hex_str: str, derived_key: bytes) -> dict:
    raw_combined = bytes.fromhex(hex_str)
    if len(raw_combined) < 32:
        return {}
    iv_bytes = raw_combined[:16]
    encrypted_bytes = raw_combined[16:]
    cipher = AES.new(derived_key, AES.MODE_CBC, iv_bytes)
    decrypted_padded = cipher.decrypt(encrypted_bytes)
    unpadded_data = unpad(decrypted_padded, 16)
    return json.loads(unpadded_data.decode("utf-8"))

def decrypt_payload_aes(hex_str: str) -> dict:
    return decrypt_payload_derived(hex_str, PAYLOAD_AES_KEY)

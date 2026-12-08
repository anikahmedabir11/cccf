import hashlib
import os
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from core.database import (
    DEFAULT_CLIENT_VERSION,
    get_db_conection,
    get_owner_client_version,
    normalize_version,
    set_owner_client_version,
)

try:
    import gridfs
    from bson import ObjectId
    from pymongo import DESCENDING, MongoClient
    PYMONGO_AVAILABLE = True
except Exception:
    PYMONGO_AVAILABLE = False
    DESCENDING = -1
    ObjectId = None
    gridfs = None
    MongoClient = None


class StorageManager:
    """Unified storage layer using MongoDB (with GridFS) and SQLite fallback."""

    def __init__(self) -> None:
        self._client = None
        self._db = None
        self._fs = None
        self._mongo_ready = False
        self._last_error = ""
        self._connect_mongo()
        self._init_sqlite_tables()

    def _connect_mongo(self) -> None:
        uri = (os.getenv("MONGO_URI") or os.getenv("MONGODB_URI") or "").strip()
        if not uri or not PYMONGO_AVAILABLE:
            if not uri:
                self._last_error = "MONGO_URI not set (using SQLite fallback)"
            else:
                self._last_error = "pymongo not installed (using SQLite fallback)"
            return

        db_name = (os.getenv("MONGO_DB_NAME") or "tenzo_auth").strip()
        try:
            client = MongoClient(uri, serverSelectionTimeoutMS=4000)
            client.admin.command("ping")
            db = client[db_name]
            self._client = client
            self._db = db
            self._fs = gridfs.GridFS(db)
            self._mongo_ready = True
            self._last_error = ""

            # Ensure indexes and default client_version
            db.app_settings.update_one(
                {"_id": "client_version"},
                {"$setOnInsert": {"value": DEFAULT_CLIENT_VERSION, "updated_at": int(time.time())}},
                upsert=True,
            )
            db.dll_request_logs.create_index([("timestamp", DESCENDING)])
            db.dll_files.create_index([("created_at", DESCENDING)])
            db.dll_files.create_index("filename")
            db.panel_sessions.create_index("token", unique=True)
        except Exception as exc:
            self._mongo_ready = False
            self._last_error = str(exc)

    def _init_sqlite_tables(self) -> None:
        con = get_db_conection()
        try:
            cur = con.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS dll_request_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT,
                    endpoint TEXT,
                    method TEXT,
                    user_agent TEXT,
                    version_sent TEXT,
                    status_code INTEGER,
                    timestamp INTEGER NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_dll_req_ts ON dll_request_logs(timestamp)")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS dll_files (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    version TEXT,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    notes TEXT,
                    storage_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS panel_sessions (
                    token TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
            """)
            con.commit()
        finally:
            con.close()

    def get_storage_info(self) -> Dict[str, Any]:
        return {
            "backend": "mongodb" if self._mongo_ready else "sqlite",
            "mongo_connected": self._mongo_ready,
            "note": self._last_error,
        }

    # ---------------- Version ----------------
    def get_client_version(self) -> str:
        if self._mongo_ready:
            doc = self._db.app_settings.find_one({"_id": "client_version"})
            val = normalize_version(doc.get("value")) if doc else ""
            return val or DEFAULT_CLIENT_VERSION
        return get_owner_client_version()

    def set_client_version(self, version: str) -> str:
        clean = normalize_version(version) or DEFAULT_CLIENT_VERSION
        if self._mongo_ready:
            self._db.app_settings.update_one(
                {"_id": "client_version"},
                {"$set": {"value": clean, "updated_at": int(time.time())}},
                upsert=True,
            )
            return clean
        return set_owner_client_version(clean)

    # ---------------- Request Logs ----------------
    def log_dll_request(
        self,
        ip: str,
        endpoint: str,
        method: str,
        user_agent: str,
        version_sent: str,
        status_code: int = 200,
    ) -> None:
        now = int(time.time())
        clean_ua = (user_agent or "")[:180]
        if self._mongo_ready:
            self._db.dll_request_logs.insert_one({
                "ip": ip,
                "endpoint": endpoint,
                "method": method,
                "user_agent": clean_ua,
                "version_sent": version_sent,
                "status_code": int(status_code),
                "timestamp": now,
            })
            return

        con = get_db_conection()
        try:
            con.execute(
                """
                INSERT INTO dll_request_logs (ip, endpoint, method, user_agent, version_sent, status_code, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ip, endpoint, method, clean_ua, version_sent, int(status_code), now),
            )
            con.commit()
        finally:
            con.close()

    def get_request_stats_and_logs(self, limit: int = 100) -> Dict[str, Any]:
        now = int(time.time())
        day_start = now - (now % 86400)

        if self._mongo_ready:
            total = self._db.dll_request_logs.count_documents({})
            today = self._db.dll_request_logs.count_documents({"timestamp": {"$gte": day_start}})
            unique_ips = len(self._db.dll_request_logs.distinct("ip"))
            cursor = self._db.dll_request_logs.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(limit)
            logs = list(cursor)
            return {
                "total_requests": total,
                "today_requests": today,
                "unique_ips": unique_ips,
                "logs": logs,
            }

        con = get_db_conection()
        try:
            cur = con.cursor()
            total = cur.execute("SELECT COUNT(*) FROM dll_request_logs").fetchone()[0]
            today = cur.execute("SELECT COUNT(*) FROM dll_request_logs WHERE timestamp >= ?", (day_start,)).fetchone()[0]
            unique_ips = cur.execute("SELECT COUNT(DISTINCT ip) FROM dll_request_logs").fetchone()[0]
            rows = cur.execute(
                "SELECT ip, endpoint, method, user_agent, version_sent, status_code, timestamp "
                "FROM dll_request_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return {
                "total_requests": total,
                "today_requests": today,
                "unique_ips": unique_ips,
                "logs": [dict(r) for r in rows],
            }
        finally:
            con.close()

    # ---------------- DLL Uploads (Raw) ----------------
    @staticmethod
    def _sanitize_filename(filename: str) -> str:
        base = os.path.basename((filename or "TenzoDLL.dll").strip())
        safe = "".join(ch for ch in base if ch.isalnum() or ch in ("-", "_", "."))
        return safe or "TenzoDLL.dll"

    def save_dll_file(self, filename: str, version: str, notes: str, data: bytes) -> Dict[str, Any]:
        safe_name = self._sanitize_filename(filename)
        clean_ver = normalize_version(version) or self.get_client_version()
        sha256 = hashlib.sha256(data).hexdigest()
        file_id = secrets.token_hex(8)
        now = int(time.time())

        if self._mongo_ready:
            grid_id = self._fs.put(data, filename=safe_name, content_type="application/octet-stream")
            doc = {
                "file_id": file_id,
                "filename": safe_name,
                "version": clean_ver,
                "size": len(data),
                "sha256": sha256,
                "notes": (notes or "").strip(),
                "gridfs_id": str(grid_id),
                "created_at": now,
            }
            self._db.dll_files.insert_one(dict(doc))
            doc.pop("gridfs_id", None)
            return doc

        upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads", "raw")
        os.makedirs(upload_dir, exist_ok=True)
        storage_name = f"{file_id}_{safe_name}"
        with open(os.path.join(upload_dir, storage_name), "wb") as f:
            f.write(data)

        con = get_db_conection()
        try:
            con.execute(
                """
                INSERT INTO dll_files (id, filename, version, size, sha256, notes, storage_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (file_id, safe_name, clean_ver, len(data), sha256, (notes or "").strip(), storage_name, now),
            )
            con.commit()
        finally:
            con.close()

        return {
            "file_id": file_id,
            "filename": safe_name,
            "version": clean_ver,
            "size": len(data),
            "sha256": sha256,
            "notes": (notes or "").strip(),
            "created_at": now,
        }

    def list_dll_files(self) -> List[Dict[str, Any]]:
        if self._mongo_ready:
            cursor = self._db.dll_files.find(
                {}, {"_id": 0, "gridfs_id": 0}
            ).sort("created_at", DESCENDING)
            return list(cursor)

        con = get_db_conection()
        try:
            rows = con.execute(
                "SELECT id AS file_id, filename, version, size, sha256, notes, created_at "
                "FROM dll_files ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()

    def get_dll_file(self, filename: Optional[str] = None, file_id: Optional[str] = None) -> Optional[Tuple[Dict[str, Any], bytes]]:
        if self._mongo_ready:
            query: Dict[str, Any] = {}
            if file_id:
                query["file_id"] = file_id
            elif filename and filename.lower() != "latest":
                query["filename"] = filename

            doc = self._db.dll_files.find_one(query, sort=[("created_at", DESCENDING)])
            if not doc:
                return None
            grid_obj = self._fs.get(ObjectId(doc["gridfs_id"]))
            raw_bytes = grid_obj.read()
            meta = {
                "file_id": doc["file_id"],
                "filename": doc["filename"],
                "version": doc.get("version", ""),
                "size": doc.get("size", len(raw_bytes)),
                "sha256": doc.get("sha256", ""),
                "created_at": doc.get("created_at", 0),
            }
            return meta, raw_bytes

        con = get_db_conection()
        try:
            if file_id:
                row = con.execute("SELECT * FROM dll_files WHERE id = ? ORDER BY created_at DESC LIMIT 1", (file_id,)).fetchone()
            elif filename and filename.lower() != "latest":
                row = con.execute("SELECT * FROM dll_files WHERE filename = ? ORDER BY created_at DESC LIMIT 1", (filename,)).fetchone()
            else:
                row = con.execute("SELECT * FROM dll_files ORDER BY created_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads", "raw")
            file_path = os.path.join(upload_dir, row["storage_name"])
            if not os.path.exists(file_path):
                return None
            with open(file_path, "rb") as f:
                raw_bytes = f.read()
            meta = {
                "file_id": row["id"],
                "filename": row["filename"],
                "version": row["version"],
                "size": row["size"],
                "sha256": row["sha256"],
                "created_at": row["created_at"],
            }
            return meta, raw_bytes
        finally:
            con.close()

    def delete_dll_file(self, file_id: str) -> bool:
        if self._mongo_ready:
            doc = self._db.dll_files.find_one({"file_id": file_id})
            if not doc:
                return False
            try:
                self._fs.delete(ObjectId(doc["gridfs_id"]))
            except Exception:
                pass
            self._db.dll_files.delete_one({"file_id": file_id})
            return True

        con = get_db_conection()
        try:
            row = con.execute("SELECT storage_name FROM dll_files WHERE id = ?", (file_id,)).fetchone()
            if not row:
                return False
            upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads", "raw")
            file_path = os.path.join(upload_dir, row["storage_name"])
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except Exception:
                    pass
            con.execute("DELETE FROM dll_files WHERE id = ?", (file_id,))
            con.commit()
            return True
        finally:
            con.close()

    # ---------------- Panel Sessions ----------------
    def create_panel_session(self, email: str, ttl_seconds: int = 86400) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        expires = now + ttl_seconds
        if self._mongo_ready:
            self._db.panel_sessions.insert_one({
                "token": token,
                "email": email,
                "created_at": now,
                "expires_at": expires,
            })
            return token

        con = get_db_conection()
        try:
            con.execute(
                "INSERT INTO panel_sessions (token, email, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (token, email, now, expires),
            )
            con.commit()
            return token
        finally:
            con.close()

    def verify_panel_session(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        now = int(time.time())
        if self._mongo_ready:
            doc = self._db.panel_sessions.find_one({"token": token})
            if not doc or doc.get("expires_at", 0) < now:
                return None
            return {"email": doc["email"], "expires_at": doc["expires_at"]}

        con = get_db_conection()
        try:
            row = con.execute("SELECT email, expires_at FROM panel_sessions WHERE token = ?", (token,)).fetchone()
            if not row or row["expires_at"] < now:
                return None
            return {"email": row["email"], "expires_at": row["expires_at"]}
        finally:
            con.close()

    def delete_panel_session(self, token: str) -> None:
        if not token:
            return
        if self._mongo_ready:
            self._db.panel_sessions.delete_one({"token": token})
            return
        con = get_db_conection()
        try:
            con.execute("DELETE FROM panel_sessions WHERE token = ?", (token,))
            con.commit()
        finally:
            con.close()


storage = StorageManager()


import sqlite3
import hashlib
import secrets
from pathlib import Path

DB_PATH = Path("data/filesentinel.db")
PBKDF2_ITERATIONS = 200_000


def connect_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def create_table():
    with connect_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS file_baseline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT UNIQUE NOT NULL,
                sha256_hash TEXT NOT NULL,
                last_updated TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def create_event_table():
    with connect_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT,
                event_time TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def create_protection_tables():
    with connect_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admin_credentials (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS baseline_backups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                snapshot_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                backed_up_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS baseline_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                details TEXT,
                event_time TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


# -----------------------------
# ADMIN PASSWORD
# -----------------------------

def is_admin_configured():
    create_protection_tables()

    with connect_db() as conn:
        row = conn.execute(
            "SELECT id FROM admin_credentials WHERE id = 1"
        ).fetchone()

    return row is not None


def _hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    ).hex()


def setup_admin_password(password):
    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    create_protection_tables()

    if is_admin_configured():
        return False, "Admin password is already configured."

    salt = secrets.token_bytes(16)
    password_hash = _hash_password(password, salt)

    with connect_db() as conn:
        conn.execute("""
            INSERT INTO admin_credentials (id, salt, password_hash)
            VALUES (1, ?, ?)
        """, (salt.hex(), password_hash))

        conn.execute("""
            INSERT INTO baseline_audit (action, details)
            VALUES (?, ?)
        """, ("ADMIN PASSWORD CREATED", "Initial admin password configured"))

    return True, "Admin password configured successfully."


def verify_admin_password(password):
    create_protection_tables()

    with connect_db() as conn:
        row = conn.execute("""
            SELECT salt, password_hash
            FROM admin_credentials
            WHERE id = 1
        """).fetchone()

    if row is None:
        return False

    salt_hex, stored_hash = row
    salt = bytes.fromhex(salt_hex)
    entered_hash = _hash_password(password, salt)

    return secrets.compare_digest(entered_hash, stored_hash)


# -----------------------------
# BASELINE FUNCTIONS
# -----------------------------

def save_baseline(file_path, file_hash):
    with connect_db() as conn:
        conn.execute("""
            INSERT INTO file_baseline (file_path, sha256_hash)
            VALUES (?, ?)
            ON CONFLICT(file_path)
            DO UPDATE SET
                sha256_hash = excluded.sha256_hash,
                last_updated = CURRENT_TIMESTAMP
        """, (str(file_path), file_hash))


def get_baseline():
    create_table()

    with connect_db() as conn:
        return conn.execute("""
            SELECT file_path, sha256_hash, last_updated
            FROM file_baseline
            ORDER BY file_path
        """).fetchall()


def clear_baseline(admin_password=None):
    if not admin_password or not verify_admin_password(admin_password):
        return False, "Admin authentication required to clear baseline."

    with connect_db() as conn:
        conn.execute("DELETE FROM file_baseline")

        conn.execute("""
            INSERT INTO baseline_audit (action, details)
            VALUES (?, ?)
        """, ("BASELINE CLEARED", "Trusted baseline manually cleared"))

    return True, "Baseline cleared successfully."


def get_file_count():
    with connect_db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM file_baseline"
        ).fetchone()[0]


def replace_baseline(records, action, details="", admin_password=None):
    """
    Back up the current baseline and replace it atomically.
    Each record is (file_path, sha256_hash).
    """
    if not admin_password or not verify_admin_password(admin_password):
      raise PermissionError("Admin authentication required to replace baseline.")
    create_table()
    create_protection_tables()

    with connect_db() as conn:
        current_records = conn.execute("""
            SELECT file_path, sha256_hash
            FROM file_baseline
        """).fetchall()

        # Save the current baseline as a snapshot.
        if current_records:
            snapshot_row = conn.execute("""
                SELECT COALESCE(MAX(snapshot_id), 0) + 1
                FROM baseline_backups
            """).fetchone()

            snapshot_id = snapshot_row[0]

            conn.executemany("""
                INSERT INTO baseline_backups
                (snapshot_id, file_path, sha256_hash)
                VALUES (?, ?, ?)
            """, [
                (snapshot_id, path, file_hash)
                for path, file_hash in current_records
            ])

        # Replace the trusted baseline.
        conn.execute("DELETE FROM file_baseline")

        conn.executemany("""
            INSERT INTO file_baseline (file_path, sha256_hash)
            VALUES (?, ?)
        """, records)

        conn.execute("""
            INSERT INTO baseline_audit (action, details)
            VALUES (?, ?)
        """, (action, details))


# -----------------------------
# BACKUP AND RESTORE
# -----------------------------

def get_backup_history():
    create_protection_tables()

    with connect_db() as conn:
        return conn.execute("""
            SELECT
                snapshot_id,
                MAX(backed_up_at),
                COUNT(*)
            FROM baseline_backups
            GROUP BY snapshot_id
            ORDER BY snapshot_id DESC
        """).fetchall()


def restore_baseline_backup(snapshot_id, admin_password=None):
    if not admin_password or not verify_admin_password(admin_password):
        return False, "Admin authentication required to restore baseline."
    create_table()
    create_protection_tables()

    with connect_db() as conn:
        backup_records = conn.execute("""
            SELECT file_path, sha256_hash
            FROM baseline_backups
            WHERE snapshot_id = ?
        """, (snapshot_id,)).fetchall()

        if not backup_records:
            return False, "Selected backup is empty or unavailable."

        current_records = conn.execute("""
            SELECT file_path, sha256_hash
            FROM file_baseline
        """).fetchall()

        # Back up the current baseline before restoring.
        if current_records:
            new_snapshot_id = conn.execute("""
                SELECT COALESCE(MAX(snapshot_id), 0) + 1
                FROM baseline_backups
            """).fetchone()[0]

            conn.executemany("""
                INSERT INTO baseline_backups
                (snapshot_id, file_path, sha256_hash)
                VALUES (?, ?, ?)
            """, [
                (new_snapshot_id, path, file_hash)
                for path, file_hash in current_records
            ])

        conn.execute("DELETE FROM file_baseline")

        conn.executemany("""
            INSERT INTO file_baseline (file_path, sha256_hash)
            VALUES (?, ?)
        """, backup_records)

        conn.execute("""
            INSERT INTO baseline_audit (action, details)
            VALUES (?, ?)
        """, (
            "BASELINE RESTORED",
            f"Restored baseline from backup snapshot {snapshot_id}"
        ))

    return True, f"Baseline restored from backup #{snapshot_id}."


def get_baseline_audit():
    create_protection_tables()

    with connect_db() as conn:
        return conn.execute("""
            SELECT action, details, event_time
            FROM baseline_audit
            ORDER BY id DESC
        """).fetchall()


# -----------------------------
# SECURITY EVENTS
# -----------------------------

def save_event(file_path, event_type, details=""):
    create_event_table()

    with connect_db() as conn:
        conn.execute("""
            INSERT INTO security_events
            (file_path, event_type, details)
            VALUES (?, ?, ?)
        """, (str(file_path), event_type, details))


def get_events():
    create_event_table()

    with connect_db() as conn:
        return conn.execute("""
            SELECT file_path, event_type, details, event_time
            FROM security_events
            ORDER BY id DESC
        """).fetchall()
    
def clear_events():
    create_event_table()

    with connect_db() as conn:
        conn.execute("DELETE FROM security_events")

    return True, "All security events cleared successfully."    


if __name__ == "__main__":
    create_table()
    create_event_table()
    create_protection_tables()
    print("FileSentinel database initialized successfully.")

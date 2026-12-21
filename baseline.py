
"""FileSentinel - Protected Baseline Management"""

from pathlib import Path

from hash_engine import calculate_sha256

from database import (
    create_table,
    create_protection_tables,
    get_baseline,
    replace_baseline,
    verify_admin_password
)

MONITORED_DIR = Path("data/monitored_files")


def create_baseline(password):
    create_table()
    create_protection_tables()

    if not verify_admin_password(password):
        return {
            "success": False,
            "message": "Incorrect admin password.",
            "count": 0
        }

    if not MONITORED_DIR.exists():
        return {
            "success": False,
            "message": "Monitored folder does not exist.",
            "count": 0
        }

    records = []

    for file_path in MONITORED_DIR.rglob("*"):

        if not file_path.is_file():
            continue

        file_hash = calculate_sha256(file_path)

        if file_hash is not None:
            records.append((str(file_path), file_hash))

    if not records:
        return {
            "success": False,
            "message": "No readable files found. Existing baseline was not changed.",
            "count": 0
        }

    replace_baseline(
        records,
        action="BASELINE UPDATED",
        details=f"Trusted baseline updated with {len(records)} files.",
        admin_password=password
    )
    return {
        "success": True,
        "message": "Baseline updated successfully. Previous baseline backed up if available.",
        "count": len(records)
    }


def display_baseline():
    records = get_baseline()

    print("\nFILESENTINEL BASELINE")
    print("-" * 60)

    if not records:
        print("No baseline records found.")
        return

    for file_path, file_hash, updated in records:
        print(f"\nFile: {file_path}")
        print(f"SHA-256: {file_hash}")
        print(f"Updated: {updated}")


if __name__ == "__main__":
    print(
        "Baseline updates must be performed through the protected "
        "FileSentinel dashboard."
    )
    display_baseline()

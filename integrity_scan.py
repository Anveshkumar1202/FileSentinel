
"""FileSentinel - Advanced File Integrity Scanner"""

from pathlib import Path

from hash_engine import calculate_sha256
from database import get_baseline

MONITORED_DIR = Path("data/monitored_files")


def scan_integrity():

    results = []

    # -----------------------------
    # LOAD TRUSTED BASELINE
    # -----------------------------

    baseline_records = get_baseline()

    baseline_map = {
        str(Path(file_path).resolve()): file_hash
        for file_path, file_hash, updated in baseline_records
    }

    current_files = set()

    # -----------------------------
    # SCAN CURRENT FILES
    # -----------------------------

    if MONITORED_DIR.exists():

        for file_path in MONITORED_DIR.rglob("*"):

            if not file_path.is_file():
                continue

            resolved_path = str(file_path.resolve())

            current_files.add(resolved_path)

            # File information
            try:
                file_size = round(
                    file_path.stat().st_size / 1024,
                    2
                )

                extension = file_path.suffix.lower() or "No extension"

            except OSError:
                file_size = None
                extension = "Unknown"

            # Calculate current hash
            current_hash = calculate_sha256(file_path)

            original_hash = baseline_map.get(resolved_path)

            # -----------------------------
            # DETERMINE FILE STATUS
            # -----------------------------

            if current_hash is None:

                status = "UNREADABLE"
                details = "Unable to calculate file hash"

            elif original_hash is None:

                status = "NEW FILE"
                details = "File not present in trusted baseline"

            elif current_hash == original_hash:

                status = "SAFE"
                details = "File matches trusted baseline"

            else:

                status = "MODIFIED"
                details = "SHA-256 hash mismatch detected"

            # -----------------------------
            # STORE SCAN RESULT
            # -----------------------------

            results.append({

                "File": str(file_path),

                "Status": status,

                "Size (KB)": file_size,

                "Extension": extension,

                "Expected SHA-256": original_hash or "N/A",

                "Actual SHA-256": current_hash or "N/A",

                "Details": details

            })

    # -----------------------------
    # DETECT MISSING FILES
    # -----------------------------

    for original_path, original_hash in baseline_map.items():

        if original_path not in current_files:

            results.append({

                "File": original_path,

                "Status": "MISSING",

                "Size (KB)": None,

                "Extension": Path(original_path).suffix.lower() or "Unknown",

                "Expected SHA-256": original_hash,

                "Actual SHA-256": "N/A",

                "Details": "File exists in baseline but is missing"

            })

    # -----------------------------
    # SORT RESULTS
    # -----------------------------

    status_order = {
        "MODIFIED": 1,
        "MISSING": 2,
        "UNREADABLE": 3,
        "NEW FILE": 4,
        "SAFE": 5
    }

    results.sort(
        key=lambda item: (
            status_order.get(item["Status"], 6),
            item["File"].lower()
        )
    )

    return results


# -----------------------------
# SCAN SUMMARY
# -----------------------------

def get_scan_summary(results):

    summary = {
        "TOTAL": len(results),
        "SAFE": 0,
        "MODIFIED": 0,
        "NEW FILE": 0,
        "MISSING": 0,
        "UNREADABLE": 0
    }

    for item in results:

        status = item["Status"]

        if status in summary:
            summary[status] += 1

    return summary

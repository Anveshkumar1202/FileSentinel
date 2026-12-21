
import time
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from hash_engine import calculate_sha256
from database import (
    create_table,
    create_event_table,
    get_baseline,
    save_event
)

MONITORED_DIR = Path("data/monitored_files")


def get_baseline_map():
    records = get_baseline()

    return {
        str(Path(file_path).resolve()): file_hash
        for file_path, file_hash, updated in records
    }


class FileSentinelHandler(FileSystemEventHandler):

    def __init__(self):
        super().__init__()

        self.last_events = {}
        self.last_hashes = {}

        self.debounce_seconds = 1.0

    # -----------------------------
    # DUPLICATE EVENT FILTER
    # -----------------------------

    def is_duplicate(self, event_type, file_path):

        key = (event_type, str(Path(file_path).resolve()))

        current_time = time.monotonic()

        last_time = self.last_events.get(key, 0)

        if current_time - last_time < self.debounce_seconds:
            return True

        self.last_events[key] = current_time

        return False

    # -----------------------------
    # FILE CREATED
    # -----------------------------

    def on_created(self, event):

        if event.is_directory:
            return

        file_path = Path(event.src_path)
        resolved_path = str(file_path.resolve())

        if self.is_duplicate("CREATED", file_path):
            return

        print(f"\n[CREATED] {file_path}")

        current_hash = calculate_sha256(file_path)

        if current_hash is not None:
            self.last_hashes[resolved_path] = current_hash

        save_event(
            file_path,
            "CREATED",
            "New file detected"
        )

    # -----------------------------
    # FILE MODIFIED
    # -----------------------------

    def on_modified(self, event):

        if event.is_directory:
            return

        file_path = Path(event.src_path)
        resolved_path = str(file_path.resolve())

        # Calculate current file hash
        time.sleep(0.3)

        current_hash = calculate_sha256(file_path)

        if current_hash is None:
            return

        # Ignore unchanged content
        previous_hash = self.last_hashes.get(resolved_path)

        if previous_hash == current_hash:
            return

        # Apply time-based duplicate filter
        if self.is_duplicate("MODIFIED", file_path):
            return

        # Update last known hash
        self.last_hashes[resolved_path] = current_hash

        # Compare with trusted baseline
        baseline_map = get_baseline_map()

        original_hash = baseline_map.get(resolved_path)

        if original_hash is None:

            if previous_hash is None:

                print(f"\n[NEW FILE] {file_path}")

                save_event(
                    file_path,
                    "NEW FILE",
                    "File has no trusted baseline"
                )

            else:

                print(f"\n[MODIFIED] Unbaselined file: {file_path}")

                save_event(
                    file_path,
                    "MODIFIED",
                    "Unbaselined file content changed"
                )

        elif original_hash != current_hash:

            print(f"\n[ALERT] FILE MODIFIED: {file_path}")

            save_event(
                file_path,
                "MODIFIED",
                "SHA-256 hash mismatch"
            )

        else:

            print(f"\n[INFO] File matches trusted baseline: {file_path}")

    # -----------------------------
    # FILE DELETED
    # -----------------------------

    def on_deleted(self, event):

        if event.is_directory:
            return

        file_path = Path(event.src_path)
        resolved_path = str(file_path.resolve())

        if self.is_duplicate("DELETED", file_path):
            return

        self.last_hashes.pop(resolved_path, None)

        print(f"\n[ALERT] FILE DELETED: {file_path}")

        save_event(
            file_path,
            "DELETED",
            "Monitored file was deleted"
        )

    # -----------------------------
    # FILE MOVED / RENAMED
    # -----------------------------

    def on_moved(self, event):

        if event.is_directory:
            return

        source_path = Path(event.src_path)
        destination_path = Path(event.dest_path)

        source_resolved = str(source_path.resolve())
        destination_resolved = str(destination_path.resolve())

        if self.is_duplicate("MOVED", source_path):
            return

        # Transfer cached hash to the new path
        previous_hash = self.last_hashes.pop(
            source_resolved,
            None
        )

        if previous_hash is not None:
            self.last_hashes[destination_resolved] = previous_hash

        print(
            f"\n[MOVED] {source_path} -> {destination_path}"
        )

        save_event(
            source_path,
            "MOVED",
            f"File moved or renamed to {destination_path}"
        )


# -----------------------------
# STANDALONE MONITORING
# -----------------------------

def start_monitoring():

    create_table()
    create_event_table()

    if not MONITORED_DIR.exists():

        print("Monitored directory does not exist.")
        return

    event_handler = FileSentinelHandler()

    observer = Observer()

    observer.schedule(
        event_handler,
        str(MONITORED_DIR),
        recursive=True
    )

    observer.start()

    print("\n================================")
    print(" FILE SENTINEL MONITOR STARTED")
    print("================================")

    print(f"Monitoring: {MONITORED_DIR}")
    print("Press CTRL+C to stop monitoring.\n")

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        observer.stop()

        print("\nMonitoring stopped.")

    observer.join()


# -----------------------------
# DASHBOARD OBSERVER
# -----------------------------

def create_observer():

    create_table()
    create_event_table()

    MONITORED_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    event_handler = FileSentinelHandler()

    observer = Observer()

    observer.schedule(
        event_handler,
        str(MONITORED_DIR),
        recursive=True
    )

    return observer


if __name__ == "__main__":
    start_monitoring()

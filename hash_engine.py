
import hashlib
from pathlib import Path


def calculate_sha256(file_path):
    """
    Calculate the SHA-256 hash of a file.

    Args:
        file_path: Path of the file.

    Returns:
        SHA-256 hash as a hexadecimal string.
    """

    sha256_hash = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:

            # Read the file in small chunks
            for chunk in iter(lambda: file.read(4096), b""):
                sha256_hash.update(chunk)

        return sha256_hash.hexdigest()

    except (OSError, PermissionError) as error:
        print(f"Error reading file: {error}")
        return None


def compare_hashes(old_hash, new_hash):
    """
    Compare two SHA-256 hashes.

    Returns:
        True if hashes match, otherwise False.
    """

    if old_hash is None or new_hash is None:
        return False

    return old_hash == new_hash


def verify_file_integrity(file_path, original_hash):
    """
    Check whether a file has changed since
    its original hash was recorded.
    """

    current_hash = calculate_sha256(file_path)

    if current_hash is None:
        return False

    return compare_hashes(original_hash, current_hash)


if __name__ == "__main__":

    test_file = Path("data/monitored_files/test.txt")

    if test_file.exists():

        file_hash = calculate_sha256(test_file)

        print("\nFILE SENTINEL - HASH ENGINE")
        print("--------------------------")
        print(f"File: {test_file}")
        print(f"SHA-256: {file_hash}")
        print(f"Hash length: {len(file_hash)} characters")

    else:
        print("Test file not found.")
        print("Create monitored_files/test.txt first.")


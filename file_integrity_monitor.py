import hashlib
import os
import sys
from datetime import datetime

# Get folder from command line
FOLDER = sys.argv[1] if len(sys.argv) > 1 else "test_folder"

# Store baseline separately for each monitored folder
HASH_FILE = os.path.join(FOLDER, ".file_hashes.txt")

# Security log
LOG_FILE = "security.log"


def calculate_hash(filepath):
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def write_log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] {message}\n")


def scan_folder():
    hashes = {}

    if not os.path.exists(FOLDER):
        print(f"Error: Folder '{FOLDER}' does not exist.")
        sys.exit(1)

    for root, dirs, files in os.walk(FOLDER):

        # Do not scan the baseline file itself
        if ".file_hashes.txt" in files:
            files.remove(".file_hashes.txt")

        for filename in files:
            filepath = os.path.join(root, filename)

            try:
                hashes[filepath] = calculate_hash(filepath)

            except (PermissionError, OSError) as e:
                print(f"[WARNING] Could not read {filepath}: {e}")

    return hashes


def save_hashes(hashes):
    with open(HASH_FILE, "w") as f:
        for filepath, filehash in hashes.items():
            f.write(f"{filepath}|{filehash}\n")


current_hashes = scan_folder()

new_count = 0
modified_count = 0
deleted_count = 0

print("\n========== SECURITY SCAN ==========")
print(f"Monitoring folder: {FOLDER}")

if not os.path.exists(HASH_FILE):

    save_hashes(current_hashes)

    print("\nBaseline created successfully.")
    write_log(f"Baseline created for: {FOLDER}")

else:

    old_hashes = {}

    with open(HASH_FILE, "r") as f:
        for line in f:
            line = line.strip()

            if "|" in line:
                filepath, filehash = line.split("|", 1)
                old_hashes[filepath] = filehash

    for filepath, filehash in current_hashes.items():

        if filepath not in old_hashes:
            print(f"[NEW FILE] {filepath}")
            write_log(f"NEW FILE: {filepath}")
            new_count += 1

        elif old_hashes[filepath] != filehash:
            print(f"[MODIFIED] {filepath}")
            write_log(f"MODIFIED FILE: {filepath}")
            modified_count += 1

    for filepath in old_hashes:

        if filepath not in current_hashes:
            print(f"[DELETED] {filepath}")
            write_log(f"DELETED FILE: {filepath}")
            deleted_count += 1

    save_hashes(current_hashes)


print("\n---------- SUMMARY ----------")
print(f"New files      : {new_count}")
print(f"Modified files : {modified_count}")
print(f"Deleted files  : {deleted_count}")
print("-----------------------------")
print("Scan completed.")
print("==============================\n")

write_log(
    f"Scan summary - New: {new_count}, "
    f"Modified: {modified_count}, "
    f"Deleted: {deleted_count}"
)

write_log("Scan completed.")

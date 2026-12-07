import hashlib
import secrets
import hmac
import json
import os
import getpass


PASSWORD_FILE = "password_record.json"
MANIFEST_FILE = "file_manifest.json"
ITERATIONS = 600000
CHUNK_SIZE = 1024 * 1024



def register_password():
    password = getpass.getpass("Enter a password: ")
    if not password:
        print("Password cannot be empty.")
        return
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS)

    record = {
        "salt": salt.hex(),
        "hash": password_hash.hex(),
        "iterations": ITERATIONS }


    with open(PASSWORD_FILE, "w") as file:
        json.dump(record, file, indent=4)

    print("Password registered successfully.")


def verify_password():
    if not os.path.exists(PASSWORD_FILE):
        print("No password record found. Register first.")
        return

    with open(PASSWORD_FILE, "r") as file:
        record = json.load(file)

    password = getpass.getpass("Enter your password: ")

    salt = bytes.fromhex(record["salt"])
    stored_hash = bytes.fromhex(record["hash"])
    iterations = record["iterations"]

    entered_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

    if hmac.compare_digest(entered_hash, stored_hash):
        print("Password is correct.")
    else:
        print("Incorrect password.")




def calculate_file_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def calculate_and_save_file_hash():
    file_path = input("Enter file path: ").strip()

    if not os.path.isfile(file_path):
        print("File not found.")
        return

    digest = calculate_file_hash(file_path)

    manifest = {
        "filename": os.path.basename(file_path),
        "sha256": digest
    }

    with open(MANIFEST_FILE, "w") as file:
        json.dump(manifest, file, indent=4)

    print("File hash calculated and saved.")
    print("SHA-256:", digest)


def verify_file_integrity():
    if not os.path.exists(MANIFEST_FILE):
        print("No file manifest found. Calculate the hash first.")
        return

    with open(MANIFEST_FILE, "r") as file:
        manifest = json.load(file)

    file_path = input("Enter file path to verify: ").strip()

    if not os.path.isfile(file_path):
        print("File not found.")
        return

    current_hash = calculate_file_hash(file_path)
    reference_hash = manifest["sha256"]

    if hmac.compare_digest(current_hash, reference_hash):
        print("File is unchanged. Integrity verified.")
    else:
        print("WARNING: File has been modified!")




def avalanche_effect():
    message1 = "HELLO WORLD"
    message2 = "HELLO WORLE"

    hash1 = hashlib.sha256(message1.encode()).digest()
    hash2 = hashlib.sha256(message2.encode()).digest()

    different_bits = int.from_bytes(
        hash1, "big"
    ) ^ int.from_bytes(
        hash2, "big"
    )

    bit_count = different_bits.bit_count()

    print("Message 1:", message1)
    print("Hash 1:", hash1.hex())

    print("\nMessage 2:", message2)
    print("Hash 2:", hash2.hex())

    print("\nDifferent bits:", bit_count)
    print("Total bits:", 256)


# Main function

def main():
    while True:
        print("\n===== SECURE MANAGER =====")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")

        choice = input("Choose an option: ").strip()

        if choice == "1":
            register_password()

        elif choice == "2":
            verify_password()

        elif choice == "3":
            calculate_and_save_file_hash()

        elif choice == "4":
            verify_file_integrity()

        elif choice == "5":
            avalanche_effect()

        elif choice == "0":
            print("Application closed.")
            break

        else:
            print("Invalid choice. Try again.")



main()

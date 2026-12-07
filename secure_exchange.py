
import os
import json
import base64
import getpass

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import InvalidTag

# ---------- KEY GENERATION ----------

def generate_rsa_keys():
    alice_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    bob_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    return alice_private, bob_private

def save_keys(alice_private, bob_private, password):
    os.makedirs("keys", exist_ok=True)

    alice_private_pem = alice_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    bob_private_pem = bob_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    alice_public_pem = alice_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    bob_public_pem = bob_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open("keys/alice_private.pem", "wb") as file:
        file.write(alice_private_pem)

    with open("keys/bob_private.pem", "wb") as file:
        file.write(bob_private_pem)

    with open("keys/alice_public.pem", "wb") as file:
        file.write(alice_public_pem)

    with open("keys/bob_public.pem", "wb") as file:
        file.write(bob_public_pem)

def load_private_key(path, password):
    with open(path, "rb") as file:
        return serialization.load_pem_private_key(
            file.read(),
            password=password.encode("utf-8")
        )

def load_public_key(path):
    with open(path, "rb") as file:
        return serialization.load_pem_public_key(file.read())

# ---------- DIGITAL SIGNATURE ----------

def sign_document(document, alice_private):
    signature = alice_private.sign(
        document,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signature

def verify_signature(document, signature, alice_public):
    try:
        alice_public.verify(
            signature,
            document,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except InvalidSignature:
        return False

# ---------- HYBRID ENCRYPTION ----------

def encrypt_document(document, bob_public):
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, document, None)

    wrapped_key = bob_public.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return nonce, ciphertext, wrapped_key

def decrypt_document(nonce, ciphertext, wrapped_key, bob_private):
    aes_key = bob_private.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# ---------- PACKAGE CREATION ----------

def create_package(nonce, ciphertext, wrapped_key, signature):
    package = {
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8")
    }

    os.makedirs("package", exist_ok=True)

    with open("package/medical_package.json", "w") as file:
        json.dump(package, file, indent=4)

def load_package():
    with open("package/medical_package.json", "r") as file:
        package = json.load(file)

    nonce = base64.b64decode(package["nonce"])
    ciphertext = base64.b64decode(package["ciphertext"])
    wrapped_key = base64.b64decode(package["wrapped_key"])
    signature = base64.b64decode(package["signature"])

    return nonce, ciphertext, wrapped_key, signature



def tampering_test(
    nonce, ciphertext, wrapped_key,
    signature, bob_private, alice_public,
    recovered_document
):
    print("\n--- Tampering Test ---")

    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] ^= 1

    try:
        decrypt_document(
            nonce,
            bytes(modified_ciphertext),
            wrapped_key,
            bob_private
        )

        print("Unexpected: modified ciphertext was accepted.")

    except (InvalidTag, ValueError):
        print("Tampering detected: AES-GCM decryption failed.")

    modified_document = recovered_document + b" MODIFIED"

    if verify_signature(
        modified_document, signature, alice_public
    ):
        print("Unexpected: modified document was accepted.")
    else:
        print("Tampering detected: digital signature is INVALID.")



# ---------- MAIN WORKFLOW ----------

def main():
    print("[1] Generating RSA key pairs...")

    alice_private, bob_private = generate_rsa_keys()

    password = getpass.getpass(
        "Enter a password to protect the private keys: "
    )

    if not password:
        print("Password cannot be empty.")
        return

    save_keys(alice_private, bob_private, password)

    print("[1] Key pairs generated and saved.")

    alice_private = load_private_key(
        "keys/alice_private.pem", password
    )

    bob_private = load_private_key(
        "keys/bob_private.pem", password
    )

    alice_public = load_public_key("keys/alice_public.pem")
    bob_public = load_public_key("keys/bob_public.pem")

    print("[2] Loading medical document...")

    try:
        with open("medical_report.txt", "rb") as file:
            document = file.read()
    except FileNotFoundError:
        print("medical_report.txt was not found.")
        return

    print("[2] Original medical document loaded.")

    print("[3] Alice is signing the document...")

    signature = sign_document(document, alice_private)

    print("[3] Digital signature created.")

    print("[4] Encrypting document with AES-256-GCM...")

    nonce, ciphertext, wrapped_key = encrypt_document(
        document, bob_public
    )

    print("[4] Document encrypted successfully.")

    print("[5] AES key encrypted with Bob's RSA public key.")

    print("[6] Creating secure package...")

    create_package(nonce, ciphertext, wrapped_key, signature)

    print("[6] Secure package saved: medical_package.json")

    print("\n--- Recipient side: Dr. Bob ---")

    nonce, ciphertext, wrapped_key, signature = load_package()

    try:
        recovered_document = decrypt_document(
            nonce, ciphertext, wrapped_key, bob_private
        )

        print("Document decrypted successfully.")

    except (InvalidTag, ValueError):
        print("Document decryption failed.")
        return

    if verify_signature(
        recovered_document, signature, alice_public
    ):
        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")
    else:
        print("Signature verification: INVALID")

if __name__ == "__main__":
    main()
    
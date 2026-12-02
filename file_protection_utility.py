import os
import hashlib
import base64

def derive_key(password: str, salt: bytes, length: int) -> bytes:
    """Derive a repeatable key stream from the password and salt using SHA-256."""
    key_stream = bytearray()
    counter = 0
    while len(key_stream) < length:
        data = f"{password}{counter}".encode("utf-8") + salt
        key_stream.extend(hashlib.sha256(data).digest())
        counter += 1
    return bytes(key_stream[:length])

def protect_file(filepath: str, password: str):
    if not os.path.exists(filepath):
        print("Error: File not found.")
        return

    with open(filepath, "rb") as f:
        plaintext = f.read()

    # Generate a random 16-byte salt for each encryption
    salt = os.urandom(16)
    key = derive_key(password, salt, len(plaintext))

    # XOR plaintext with the derived key stream
    encrypted_bytes = bytes(a ^ b for a, b in zip(plaintext, key))

    # Store salt + encrypted data encoded in Base64
    protected_payload = base64.b64encode(salt + encrypted_bytes)

    protected_filepath = filepath + ".enc"
    with open(protected_filepath, "wb") as f:
        f.write(protected_payload)

    print(f"Success! Protected file saved as: {protected_filepath}")

def restore_file(protected_filepath: str, password: str):
    if not os.path.exists(protected_filepath):
        print("Error: Protected file not found.")
        return

    with open(protected_filepath, "rb") as f:
        encoded_payload = f.read()

    try:
        raw_payload = base64.b64decode(encoded_payload)
    except Exception:
        print("Error: Invalid or corrupted protected file format.")
        return

    # Extract the 16-byte salt and the encrypted content
    salt = raw_payload[:16]
    encrypted_bytes = raw_payload[16:]

    key = derive_key(password, salt, len(encrypted_bytes))
    restored_bytes = bytes(a ^ b for a, b in zip(encrypted_bytes, key))

    if protected_filepath.endswith(".enc"):
        restored_filepath = protected_filepath[:-4] + ".restored"
    else:
        restored_filepath = protected_filepath + ".restored"

    with open(restored_filepath, "wb") as f:
        f.write(restored_bytes)

    print(f"Success! Restored file saved as: {restored_filepath}")

def main():
    print("--- File Protection Utility ---")
    print("1. Protect (Encrypt) a File")
    print("2. Restore (Decrypt) a File")
    choice = input("Select an option (1 or 2): ").strip()

    if choice == "1":
        filepath = input("Enter the path of the file to protect: ").strip()
        password = input("Set a protection password: ").strip()
        if not password:
            print("Error: Password cannot be empty.")
            return
        protect_file(filepath, password)

    elif choice == "2":
        filepath = input("Enter the path of the protected (.enc) file: ").strip()
        password = input("Enter the password to restore: ").strip()
        restore_file(filepath, password)

    else:
        print("Invalid selection. Please choose 1 or 2.")

if __name__ == "__main__":
    main()

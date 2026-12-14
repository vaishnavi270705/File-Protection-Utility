
import os
import base64
import hashlib
from pathlib import Path
from getpass import getpass

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


MAGIC = b"FPU1"
SALT_SIZE = 16


def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_file():
    file_path = Path(input("Enter file path: ").strip().strip('"'))

    if not file_path.is_file():
        print("File not found!")
        return

    password = getpass("Enter password: ")
    confirm = getpass("Confirm password: ")

    if not password or password != confirm:
        print("Passwords do not match or are empty!")
        return

    salt = os.urandom(SALT_SIZE)
    key = generate_key(password, salt)
    fernet = Fernet(key)

    original_data = file_path.read_bytes()
    encrypted_data = fernet.encrypt(original_data)

    output_path = Path(str(file_path) + ".encrypted")

    if output_path.exists():
        print("Output file already exists!")
        return

    output_path.write_bytes(MAGIC + salt + encrypted_data)
    print("File encrypted successfully!")
    print("Saved to:", output_path)


def decrypt_file():
    file_path = Path(input("Enter encrypted file path: ").strip().strip('"'))

    if not file_path.is_file():
        print("File not found!")
        return

    password = getpass("Enter password: ")

    try:
        data = file_path.read_bytes()

        if not data.startswith(MAGIC) or len(data) <= 20:
            print("Invalid encrypted file!")
            return

        salt = data[4:20]
        encrypted_data = data[20:]

        key = generate_key(password, salt)
        fernet = Fernet(key)

        original_data = fernet.decrypt(encrypted_data)

        output_path = Path(str(file_path) + ".decrypted")

        if output_path.exists():
            print("Output file already exists!")
            return

        output_path.write_bytes(original_data)

        print("File decrypted successfully!")
        print("Saved to:", output_path)

    except InvalidToken:
        print("Wrong password! No output file created.")
    except OSError as error:
        print("File error:", error)


while True:
    print("\n===== FILE PROTECTION UTILITY =====")
    print("1. Encrypt File")
    print("2. Decrypt File")
    print("3. Exit")

    choice = input("Choose an option: ").strip()

    if choice == "1":
        encrypt_file()
    elif choice == "2":
        decrypt_file()
    elif choice == "3":
        print("Thank you!")
        break
    else:
        print("Invalid choice!")

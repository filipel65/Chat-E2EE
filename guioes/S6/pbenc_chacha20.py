import os
import sys
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEYSTORE_FILE = 'keystore.enc'

def derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
        backend=default_backend()
    )
    key = kdf.derive(passphrase.encode())
    return key

def encrypt_file(infile, key):
    with open(infile, 'rb') as f:
        data = f.read()

    nonce = os.urandom(16)

    cipher = Cipher(algorithms.ChaCha20(key, nonce), mode=None, backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()

    with open(infile + '.enc', 'wb') as f:
        f.write(nonce + ct)

def decrypt_file(infile, key):
    with open(infile, 'rb') as f:
        data = f.read()

    nonce = data[:16]
    ct = data[16:]

    cipher = Cipher(algorithms.ChaCha20(key, nonce), mode=None, backend=default_backend())
    decryptor = cipher.decryptor()
    pt = decryptor.update(ct) + decryptor.finalize()

    with open(infile + '.dec', 'wb') as f:
        f.write(pt)

def store_key(passphrase, salt):
    key = derive_key(passphrase, salt)
    with open(KEYSTORE_FILE, 'wb') as f:
        f.write(salt+key)

def load_key(passphrase):
    with open(KEYSTORE_FILE, 'rb') as f:
        content = f.read()
        salt = content[:16]
        key = derive_key(passphrase, salt)
        stored_key = content[16:]
        if key != stored_key:
            print("Invalid passphrase.")
            sys.exit(1)
    return stored_key

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 cfich_chacha20.py <operation> <filename>")
        sys.exit(1)

    operation = sys.argv[1]

    if operation == 'setup':
        print("Setup operation is not supported for Password-Based Encryption.")
        sys.exit(1)
    elif operation == 'enc':
        passphrase = input("Enter passphrase: ")
        salt = os.urandom(16)
        store_key(passphrase, salt)
        key = load_key(passphrase)
        filename = sys.argv[2]
        encrypt_file(filename, key)
    elif operation == 'dec':
        passphrase = input("Enter passphrase: ")
        key = load_key(passphrase)
        filename = sys.argv[2]
        decrypt_file(filename, key)


if __name__ == "__main__":
    main()
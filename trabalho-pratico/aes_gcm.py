import sys
import os
import getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

def derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(passphrase.encode())

def encrypt_message(key:bytes,msg:bytes,aad:bytes=b"authenticated but unencrypted data"):
    nonce = os.urandom(12)
    cipher = AESGCM(key)
    
    ciphertext = cipher.encrypt(nonce,msg,aad)
    
    return nonce + ciphertext

def decrypt_message(key:bytes,encrypted_msg:bytes,aad:bytes=b'authenticated but unencrypted data'):
    nonce = encrypted_msg[:12]
    ciphertext = encrypted_msg[12:]
    
    cipher = AESGCM(key)
    return cipher.decrypt(nonce,ciphertext,aad)

def main():
    command = sys.argv[1]
    file = sys.argv[2]
    aad = sys.argv[3].encode() if len(sys.argv) > 3 else b"authenticated but unencrypted data"

    if command == "enc":
        encrypt_message(file,aad)
    elif command == "dec":
        decrypt_message(file,aad)

if __name__ == "__main__":
    main()
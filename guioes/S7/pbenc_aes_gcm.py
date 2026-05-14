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

def encrypt_message(file,aad):
    try:
        passphrase = getpass.getpass("insira a passphrase: ")
        salt = os.urandom(16)
        key = derive_key(passphrase, salt)

        with open(file, 'rb') as f:
            data = f.read()

        nonce = os.urandom(12)
        cipher = AESGCM(key)
        ciphertext = cipher.encrypt(nonce, data, aad)

        output_file = file + '.enc'
        with open(output_file, 'wb') as f:
            f.write(salt)      
            f.write(nonce)      
            f.write(ciphertext) 

        print(f"mensagem cifrada guardada em '{output_file}'")
        return output_file

    except FileNotFoundError as e:
        print(f"[ERROR]: ficheiro não encontrado - {e}")
        sys.exit(1)

def decrypt_message(file,aad):
    try:
        passphrase = getpass.getpass("insira a passphrase: ")

        with open(file, 'rb') as f:
            salt = f.read(16)
            nonce = f.read(12)
            ciphertext = f.read()
        key = derive_key(passphrase, salt)
        cipher = AESGCM(key)

        try:
            plaintext = cipher.decrypt(nonce, ciphertext, aad)
        except:
            print("[ERROR]: autenticação falhou! (contéudo da mensagem corrompido ou passphrase errada)")
            sys.exit(1)

        output_file = file + '.dec'
        with open(output_file, 'wb') as f:
            f.write(plaintext)

        print(f"mensagem decifrada guardada em '{output_file}'")
        return output_file

    except FileNotFoundError as e:
        print(f"[ERROR]: ficheiro não encontrado - {e}")
        sys.exit(1)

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

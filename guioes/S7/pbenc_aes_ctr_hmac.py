import sys
import os
import getpass
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend


def derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(passphrase.encode())


def encrypt_message(file):
    try:
        passphrase = getpass.getpass("insira a passphrase: ")
        salt = os.urandom(16)
        key = derive_key(passphrase, salt)

        with open(file, 'rb') as f:
            data = f.read()

        nonce = os.urandom(16)
        cipher = Cipher(algorithms.AES(key[:32]), modes.CTR(nonce))
        encryptor = cipher.encryptor()
        ct = encryptor.update(data) + encryptor.finalize()

        h = hmac.HMAC(key[32:], hashes.SHA256())
        h.update(nonce + ct)
        tag = h.finalize()

        output_file = file + '.enc'
        with open(output_file, 'wb') as f:
            f.write(salt)
            f.write(nonce)
            f.write(tag)
            f.write(ct)

        print(f"mensagem cifrada guardada em '{output_file}'")
        return output_file

    except FileNotFoundError as e:
        print(f"[ERROR]: ficheiro não encontrado - {e}")
        sys.exit(1)


def decrypt_message(file):
    try:
        passphrase = getpass.getpass("insira a pass-phrase: ")

        with open(file, 'rb') as f:
            salt = f.read(16)
            nonce = f.read(16)
            tag = f.read(32)
            data = f.read()

        key = derive_key(passphrase, salt)
        h = hmac.HMAC(key[32:], hashes.SHA256())
        h.update(nonce + data)
        try:
            h.verify(tag)
        except:
            print("[ERROR]: autenticação falhou! (contéudo da mensagem corrompido ou passphrase errada)")
            sys.exit(1)


        cipher = Cipher(algorithms.AES(key[:32]), modes.CTR(nonce))
        decryptor = cipher.decryptor()
        d = decryptor.update(data) + decryptor.finalize()

        output_file = file + '.dec'
        with open(output_file, 'wb') as f:
            f.write(d)

        print(f"mensagem decifrada guardada em '{output_file}'")
        return output_file

    except FileNotFoundError as e:
        print(f"[ERROR]: ficheiro não encontrado - {e}")
        sys.exit(1)


def main():

    command = sys.argv[1]
    file = sys.argv[2]

    if command == "enc":
        encrypt_message(file)
    elif command == "dec":
        decrypt_message(file)


if __name__ == "__main__":
    main()

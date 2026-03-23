import os
import sys
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms


def generate_key():
    return os.urandom(32)


def setup(fkey):
    key = generate_key()
    with open(fkey, 'wb') as key_file:
        key_file.write(key)

def encrypt_file(infile, fkey):
    with open(infile, 'rb') as f:
        data = f.read()

    nonce = os.urandom(16)

    cipher = Cipher(algorithms.ChaCha20(fkey, nonce), mode=None, backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()

    with open(infile + '.enc', 'wb') as f:
        f.write(nonce + ct)

def decrypt_file(infile, fkey):
    with open(infile, 'rb') as f:
        data = f.read()
    
    nonce = data[:16]
    ct = data[16:]

    cipher = Cipher(algorithms.ChaCha20(fkey, nonce), mode=None, backend=default_backend())
    decryptor = cipher.decryptor()
    pt = decryptor.update(ct) + decryptor.finalize()
    

    with open(infile + '.dec', 'wb') as f:
        f.write(pt)


if __name__ == "__main__":
    operation = sys.argv[1]
    filename = sys.argv[2]

    if operation == 'setup':
        setup(filename)
    elif operation == 'enc':
        keyfile = sys.argv[3]
        with open(keyfile, 'rb') as f:
            fkey = f.read()
        encrypt_file(filename, fkey)
    elif operation == 'dec':
        keyfile = sys.argv[3]
        with open(keyfile, 'rb') as f:
            fkey = f.read()
        decrypt_file(filename, fkey)

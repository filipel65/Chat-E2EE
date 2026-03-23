import sys
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

def encrypt_file_aes_cbc(infile, key):
    with open(infile, 'rb') as f:
        ciphertext = f.read()


    iv = os.urandom(16)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    with open(infile + '.dec_cbc', 'wb') as f:
        f.write(plaintext[16:])


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python cfich_aes_cbc.py <infile> <key>")
        sys.exit(1)

    infile = sys.argv[1]
    fkey = sys.argv[2]
    key = open(fkey, 'rb').read()

    encrypt_file_aes_cbc(infile, key)

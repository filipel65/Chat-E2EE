import sys
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os


def pad_data(data):
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data)
    padded_data += padder.finalize()
    return padded_data


def encrypt_file_aes_cbc(infile, key):
    with open(infile, 'rb') as f:
        plaintext = f.read()

    plaintext = pad_data(plaintext)

    iv = os.urandom(16)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    with open(infile + '.enc_cbc', 'wb') as f:
        f.write(iv + ciphertext)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python cfich_aes_cbc.py <infile> <key>")
        sys.exit(1)

    infile = sys.argv[1]
    fkey = sys.argv[2]
    key = open(fkey, 'rb').read()

    encrypt_file_aes_cbc(infile, key)

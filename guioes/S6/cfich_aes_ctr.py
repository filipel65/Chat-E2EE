import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def encrypt_file_aes_ctr(infile, key):
    with open(infile, 'rb') as f:
        plaintext = f.read()

    iv = default_backend().random_bytes(16)

    cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    with open(infile + '.enc_ctr', 'wb') as f:
        f.write(iv + ciphertext)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python cfich_aes_ctr.py <infile> <key>")
        sys.exit(1)

    infile = sys.argv[1]
    key = sys.argv[2]

    # Verifica se a chave tem o tamanho correto para AES (128, 192 ou 256 bits)
    if len(key) not in [16, 24, 32]:
        print("A chave AES deve ter 16, 24 ou 32 bytes (correspondendo a 128, 192 ou 256 bits)")
        sys.exit(1)

    key = key.encode('utf-8')

    encrypt_file_aes_ctr(infile, key)


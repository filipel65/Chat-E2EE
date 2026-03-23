import sys

def encrypt(cripted, plain):
    encrypt = b""
    for (n_cripted, k) in zip(cripted, plain):
        encrypt += bytes([n_cripted ^ k])
    return encrypt


def chacha20_int_attack(fctxt, pos, ptxtAtPos, newPtxtAtPos):
    # fctxt: ficheiro contendo o criptograma
    # pos: posição onde sabemos ter sido cifrado ptxAtPos
    # newPtxtAtPos: é o que se pretende vir a obter quando se decifrar o ficheiro
    with open(fctxt, 'rb') as f:
        ciphertext = f.read()

    if pos >= len(ciphertext):
        print("Posição fornecida está fora dos limites do arquivo.")
        return

    knowntext = ciphertext[pos : pos + len(ptxtAtPos)]
    enc = encrypt(knowntext, ptxtAtPos)
    new = encrypt(enc, newPtxtAtPos)

    final = ciphertext[:pos] + new + ciphertext[pos + len(ptxtAtPos):]

    with open(fctxt + '.attck', 'wb') as f:
        f.write(final)

if __name__ == "__main__":
    if len(sys.argv) != 5:
        print("Uso: python3 chacha20_int_attck.py <fctxt> <pos> <ptxtAtPos> <newPtxtAtPos>")
        sys.exit(1)

    fctxt = sys.argv[1]
    pos = int(sys.argv[2]) + 16
    ptxtAtPos = sys.argv[3].encode()
    newPtxtAtPos = sys.argv[4].encode()

    chacha20_int_attack(fctxt, pos, ptxtAtPos, newPtxtAtPos)
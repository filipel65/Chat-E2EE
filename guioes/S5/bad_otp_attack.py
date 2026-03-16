import sys
import os

def dec(ciphertext, key):
    dec_message = bytes([c ^ k for c, k in zip(ciphertext, key)])
    return dec_message

def main(inp):
    if len(inp) < 3 or not os.path.isfile(inp[1]):
        print("Comando inválido. Introduza os argumentos corretos.")
        sys.exit(1)

    palavras = inp[2:]

    with open(inp[1], 'rb') as fotp:
        ciphertext = fotp.read()
    
    for possible_key in range(256):
        key = bytes([possible_key] * len(ciphertext))
        decrypted_message = dec(ciphertext, key)

        todas_encontradas = True
        for word in palavras:
            if word.encode() not in decrypted_message:
                todas_encontradas = False
                break
        
        if todas_encontradas:
            print(decrypted_message)
            sys.exit(0)
            
    print("Nada foi encontrado.")

if __name__ == "__main__":
    main(sys.argv)

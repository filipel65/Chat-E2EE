import sys
import random

def bad_prng(n):
    """ an INSECURE pseudo-random number generator """
    random.seed(random.randbytes(2))
    return random.randbytes(n)

def enc(message, key):
    enced_message = bytes([m ^ k for m, k in zip(message, key)])
    return enced_message

def dec(ciphertext, key):
    dec_message = bytes([c ^ k for c, k in zip(ciphertext, key)])
    return dec_message

def main(inp):
    if len(inp) != 4:
        print("Uso: python3 otp.py <setup/\"enc\"/\"dec\"> <num_bytes/ficheiro_cmensagem/ficheiro_adecifrar> <ficheiro_output/ficheiro_otp/ficheiro_cchave>")
        sys.exit(1)
        
    elif inp[1].lower() not in ["setup", "enc", "dec"]:
        print("Comando inválido. Introduza os argumentos corretos.")
        sys.exit(1)
    
    elif inp[1].lower() == "setup":
        inputBytes = int(inp[2])
        randmbytes = bad_prng(inputBytes)
        with open(inp[3], 'wb') as f:
            f.write(randmbytes)
        print(f"{inputBytes} bytes aleatórios foram escritos em {inp[3]}.")
    
    elif inp[1].lower() == "enc":
        with open(inp[2], 'rb') as mf:
            message = mf.read()
        
        with open(inp[3], 'rb') as kf:
            key = kf.read()
            
        enced_message = enc(message, key)
        with open(inp[2] + ".enc", 'wb') as f:
            f.write(enced_message)
        print(f"Mensagem cifrada salva em ptxt.txt.enc.")
    
    elif inp[1].lower() == "dec":
        with open(inp[2], 'rb') as fotp:
            decrypt = fotp.read()
        
        with open(inp[3], 'rb') as fkey:
            key = fkey.read()
        
        deced_message = dec(decrypt, key)
        with open(inp[2] + ".dec", 'wb') as f:
            f.write(deced_message)
        print(f"Mensagem decifrada salva em ptxt.txt.enc.dec.")

if __name__ == "__main__":
    main(sys.argv)

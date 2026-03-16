import sys

def preproc(str):
    l = []
    for c in str:
        if c.isalpha():
            l.append(c.upper())
    return "".join(l)  

def enc(char, string):
    buffer = ord(char) - 65
    straux = ""
    for i in range(len(string)):
        aux = ord(string[i]) + buffer
        convert = preproc(chr(aux))
        straux += convert
    return straux

def dec(char, string):
    buffer = ord(char) - 65
    straux = ""
    for i in range(len(string)):
        aux = ord(string[i]) - buffer
        convert = preproc(chr(aux))
        straux += convert
    return straux

def main(inp):
    if len(inp) != 4:
        print("Uso: python cesar.py <enc/dec> <letra> <string>")
        sys.exit(1)

    if inp[1] == "enc":
        result = enc(inp[2], inp[3])
        print(result)

    else: 
        result = dec(inp[2], inp[3])
        print(result)

if __name__ == "__main__":
    main(sys.argv)

import sys

def preproc(str):
    l = []
    for c in str:
        if c.isalpha():
            l.append(c.upper())
    return "".join(l)

def enc(s1, s2):
    s1 = preproc(s1)
    s2 = preproc(s2)
    result = ''
    s1_index = 0
    for char in s2:
        if char.isalpha():
            shift = ord(s1[s1_index % len(s1)]) - ord('A')
            result += chr((ord(char) - ord('A') + shift) % 26 + ord('A'))
            s1_index += 1
        else:
            result += char
    return result

def dec(s1, s2):
    s1 = preproc(s1)
    s2 = preproc(s2)
    s1 = ''.join(chr(26 - (ord(c) - ord('A')) + ord('A')) for c in s1)
    result = ''
    s1_index = 0
    for char in s2:
        if char.isalpha():
            shift = ord(s1[s1_index % len(s1)]) - ord('A')
            result += chr((ord(char) - ord('A') - shift) % 26 + ord('A'))
            s1_index += 1
        else:
            result += char
    return result

def main(inp):
    if len(inp) != 4:
        print("Uso: python vigenere.py <enc/dec> <word_s1> <string>")
        sys.exit(1)

    if inp[1] == 'enc':
        result = enc(inp[2], inp[3])
    else:
        result = dec(inp[2], inp[3])

    print(result)

if __name__ == "__main__":
    main(sys.argv)
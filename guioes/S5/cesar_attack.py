import sys

def auxCesar_attack(string, next):
    decrypted_text = ""
    for char in string:
        if char.isalpha():
            shifted = ord(char) - next
            if char.islower():
                if shifted < ord('a'):
                    shifted += 26
            elif char.isupper():
                if shifted < ord('A'):
                    shifted += 26
            decrypted_text += chr(shifted)
        else:
            decrypted_text += char
    return decrypted_text

def cesar_attack(string, words):
    for next in range(26):
        decrypted_text = auxCesar_attack(string, next)
        if any(word.upper() in decrypted_text.upper() for word in words):
            return chr(65 + next), decrypted_text
    return None, ""

def main():
    if len(sys.argv) < 3:
        print("Usage: python3 cesar_attack.py <string> <word1> [<word2> ...]")
        sys.exit(1)
    
    string = sys.argv[1]
    words = sys.argv[2:]
    
    next, decrypted_text = cesar_attack(string, words)
    if next is not None:
        print(next)
        print(decrypted_text)
    else:
        print("")

if __name__ == "__main__":
    main()

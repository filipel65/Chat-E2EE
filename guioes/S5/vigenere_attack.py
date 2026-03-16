import sys
import string
import itertools

def vigenere_decrypt(ciphertext, key):
    decrypted = ''
    key_length = len(key)
    key_index = 0
    for char in ciphertext:
        if char == ' ':
            decrypted += ' '
            continue
        shift = string.ascii_uppercase.index(char) - string.ascii_uppercase.index(key[key_index % key_length])
        decrypted += string.ascii_uppercase[(shift) % 26]
        key_index += 1
    return decrypted

def brute_force_attack(ciphertext, key_length, words):
    max_score = 0
    best_key = ''

    for key in itertools.product(string.ascii_uppercase, repeat=key_length):
        key = ''.join(key)
        decrypted_text = vigenere_decrypt(ciphertext, key)
        score = calculate_frequency_score(decrypted_text)
        if score > max_score:
            max_score = score
            best_key = key

    return best_key

def calculate_frequency_score(text):
    letter_freq = getLetterCount(text.split())
    total_letters = sum(letter_freq.values())
    score = 0
    for letter in 'AEOSRIN':
        score += letter_freq.get(letter, 0) / total_letters
    for letter in 'ZWQJXK':
        score -= letter_freq.get(letter, 0) / total_letters
    return score

def getLetterCount(words):
    counter = {letter: 0 for letter in string.ascii_uppercase}
    for word in words:
        for letter in word.upper():
            if letter in counter:
                counter[letter] += 1
    return counter

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python3 vigenere_attack.py <key_length> <ciphertext> <word1> <word2> <etc>")
    else:
        key_length = int(sys.argv[1])
        ciphertext = sys.argv[2].upper()
        words = sys.argv[3:]
        key = brute_force_attack(ciphertext, key_length, words)
        if key:
            decrypted_text = vigenere_decrypt(ciphertext, key)
            print(key)
            print(decrypted_text)
        else:
            print("Não foi possível encontrar a chave.")

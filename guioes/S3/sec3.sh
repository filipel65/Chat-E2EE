#!/bin/bash

# Exercício 1
touch prog.c
echo "#!/usr/bin/env python3
import sys

if len(sys.argv) != 2:
    print("Usage: ./file_reader.py <filename>")
    sys.exit(1)

filename = sys.argv[1]

try:
    with open(filename, 'r') as file:
        print(file.read())
except FileNotFoundError:
    print(f"Error: File '{filename}' not found.")
    sys.exit(1)
except PermissionError:
    print(f"Error: No permission to read '{filename}'.")
    sys.exit(1)
" > prog.py

# Exercício 2
sudo adduser userssi

# Exercício 3
sudo chown userssi braga.txt

# Exercício 4
gcc -o prog prog.c
./prog braga.txt

# Exercício 5
chmod u+s prog

# Exercício 6

#!/bin/bash

# Exercício 1
echo "text goes here" | tee porto.txt braga.txt lisboa.txt

# Exercício 2
ls -l lisboa.txt

# Exercício 3
chmod a+rw porto.txt braga.txt lisboa.txt

# Exercício 4
chmod u=rx porto.txt

# Exercício 5
chmod go-r braga.txt

# Exercício 6
mkdir dir1 dir2
ls -ld dir1 dir2

# Exercício 7
chmod go-x dir2
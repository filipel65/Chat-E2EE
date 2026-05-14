#!/bin/bash


# Exercício 0
cat /etc/passwd 
cat /etc/group
# Exercício 1
sudo adduser a104080
sudo adduser a123
sudo adduser a456

# Exercício 2
sudo groupadd grupo-ssi
sudo usermod -aG grupo-ssi a104080
sudo usermod -aG grupo-ssi a123
sudo usermod -aG grupo-ssi a456
sudo groupadd par-ssi
sudo usermod -aG par-ssi a104080
sudo usermod -aG par-ssi a123

# Exercício 3
# agora aparece os utilizadores que criamos, bem como os grupos com a indicação dos utilizadores que pertencem a cada grupo

# Exercício 4
sudo chown a104080 braga.txt

# Exercício 5
cat braga.txt # permission denied

# Exercício 6
sudo su - a104080

# Exercício 7
# retorna os grupos a que foi adicionado (grupo-ssi e par-ssi)

# Exercício 8
cat braga.txt
# desta vez é possível ler o ficheiro
# Projeto SSI — Sistema de chat com E2EE

**Grupo 38** — 2025/2026

## Índice

1. [Introdução](#1-introdução)
2. [Arquitetura da solução](#2-arquitetura-da-solução)
3. [Modelo de segurança](#3-modelo-de-segurança)
4. [Limitações e melhorias futuras](#4-limitações-e-melhorias-futuras)

## 1. Introdução

## 2. Arquitetura da solução

### 2.1. Visão geral

O sistema implementa um chat com **End-to-End Encryption** (E2EE)
baseado num modelo cliente-servidor, escrito em Python e usando
exclusivamente primitivas da biblioteca `cryptography`.

A comunicação entre entidades usa sockets TCP, com mensagens
serializadas em JSON e cifradas com AES-GCM após o handshake. O
sistema está dividido em quatro módulos:

- **`server.py`** — servidor central, age como Autoridade de
  Certificação (CA), encaminha mensagens E2EE entre clientes e
  gere o armazenamento persistente de utilizadores e mensagens
  offline.
- **`client.py`** — cliente interativo com interface de comandos
  (`/register`, `/login`, `/msg`, `/getkey`, `/group`, `/list`,
  `/quit`).
- **`net.py`** — camada de transporte; define a classe
  `SecureChannel` que encapsula o canal cifrado com proteção
  anti-replay.
- **`crypto_utils.py`** — primitivas criptográficas e protocolos
  (AES-GCM, X25519, Ed25519, HKDF, Scrypt, X3DH, X3DH com OPK).

O servidor é considerado **honest-but-curious**: confia-se para
encaminhamento e gestão de identidades, mas não para
confidencialidade. O conteúdo das mensagens é cifrado
ponta-a-ponta e opaco ao servidor.

### 2.2. Fluxos de comunicação

#### 2.2.1. Handshake cliente-servidor

Ao estabelecer ligação, é feita uma troca **ECDH efémera** com
autenticação do servidor:

Cliente                                  Servidor
|                                        |
|     hello: eph_pub_S, sign_pub, sig    |
|<---------------------------------------|
|                                        |
|          hello: eph_pub_C              |
|--------------------------------------->|
|                                        |
| Derivação (HKDF): chave de sessão K    |

O servidor envia a sua chave efémera X25519 assinada com a chave
de longa duração Ed25519. O cliente verifica a assinatura contra
a `server_pub` guardada localmente (TOFU — Trust On First Use). O
cliente envia depois a sua chave efémera. Ambos derivam, via
HKDF-SHA256, uma chave de sessão AES-256 partilhada.

A partir deste ponto, toda a comunicação cliente-servidor passa
pela classe `SecureChannel` (ver 2.3).

#### 2.2.2. Registo

O cliente gera localmente as chaves de identidade (Ed25519 +
X25519), uma Signed Pre-Key (X25519 assinada com a Identity Key)
e 10 One-Time Pre-Keys. A password nunca é enviada ao servidor:
o cliente deriva localmente um hash via Scrypt e envia apenas o
hash e o salt.

O servidor emite um certificado assinado pela sua chave de CA,
ligando o `username` às chaves públicas do utilizador, e guarda
estes dados em `users.json`. O cliente, por sua vez, guarda as
suas chaves privadas em `keys/<user>.json`, cifradas com uma
chave derivada da password via Scrypt.

#### 2.2.3. Login

O cliente pede ao servidor o `salt` da password (round-trip
necessário para que o cliente derive o mesmo hash que está
guardado). Calcula `Scrypt(password, salt)` localmente e envia
apenas o hash. O servidor compara com o registado. Em caso
de sucesso, entrega quaisquer mensagens offline pendentes.

#### 2.2.4. Envio de mensagem E2EE (X3DH)

A Alice obtém do servidor o certificado do Bob, a sua Signed
Pre-Key e uma One-Time Pre-Key (descartável). Valida o
certificado (assinatura da CA, username, validade temporal) e a
assinatura da SPK contra a Identity Key do Bob.

Gera uma chave efémera X25519 e calcula três trocas DH: com a
IK, SPK e OPK do Bob. Deriva via HKDF a chave de mensagem
`msg_key = HKDF(DH1 || DH2 || DH3)`, cifra a mensagem com
AES-GCM, e assina o pacote com a sua Identity Key.

O servidor recebe um `payload` opaco (não consegue ler nem
verificar conteúdo) e encaminha-o ao Bob. O Bob valida a
assinatura, refaz as três DHs com as suas chaves privadas,
deriva a mesma `msg_key`, decifra, e apaga a OPK usada.

Se não houver OPKs disponíveis, o sistema cai para X3DH com
apenas 2 DH (IK e SPK), perdendo a camada extra de forward
secrecy mas mantendo confidencialidade e autenticidade.

### 2.3. Funcionalidades implementadas

**Funcionalidades base:**

- Registo e autenticação por password (hash derivado no cliente)
- Lista de utilizadores online (`/list`)
- Mensagens E2EE 1-para-1 com X3DH ou X3DH-com-OPK consoante
  disponibilidade
- Distribuição autenticada de chaves públicas via certificados
  assinados pela CA do servidor

**Valorizações implementadas:**

- **PKI custom**: o servidor age como CA self-signed, emitindo
  certificados que ligam username a chaves públicas. Os
  certificados têm timestamps `issued_at`/`expires_at` e são
  validados pelo cliente em cada `/getkey`.
- **Forward secrecy via OPKs**: cada mensagem inicial usa uma
  OPK descartável (apagada após uso), garantindo que o
  comprometimento futuro da Identity Key não compromete
  mensagens passadas.
- **Mensagens offline**: o servidor guarda payloads cifrados
  para destinatários ausentes; ao fazer login, o utilizador
  recebe-os automaticamente.
- **Reabastecimento de OPKs**: quando o stock se esgota, o
  cliente envia novo lote via `upload_prekeys`.
- **Mensagens de grupo**: comando `/group` permite envio
  simultâneo cifrado para múltiplos destinatários (uma cifra
  E2EE por destinatário).
- **Anti-replay** no canal cliente-servidor (ver 3.4).
- **Persistência segura de chaves privadas**: as chaves
  privadas no cliente ficam cifradas localmente com chave
  derivada da password do utilizador via Scrypt.

### 2.4. Gestão de chaves

O sistema usa vários tipos de chaves com diferentes ciclos de vida.

**No servidor:** o par de chaves do CA (Ed25519) é gerado no primeiro
arranque e guardado em `server_keys.json`. Para cada utilizador
registado, o servidor armazena apenas dados públicos — hash Scrypt
da password (com salt), chaves públicas (IK, SPK, OPKs) e o
certificado emitido. Nada disto permite ao servidor ler mensagens
ou personificar utilizadores.

**No cliente:** as chaves privadas (IK Ed25519, IK X25519, SPK, OPKs)
são guardadas em `keys/<username>.json`, cifradas com AES-GCM
usando uma chave derivada da password via Scrypt
(`N=2^14, r=8, p=1`). Sem a password, o ficheiro é inútil.

**Em memória:** a chave de sessão do canal cliente-servidor é
derivada via HKDF a partir do ECDH efémero do handshake, e existe
apenas durante a ligação TCP. As chaves de mensagem E2EE são
derivadas via HKDF dos três DHs do X3DH e existem só o tempo
necessário para cifrar/decifrar uma mensagem.

A separação de domínios criptográficos é garantida pelas info
strings do HKDF (`"chat-session-v1"`, `"x3dh-msg-v1"`), evitando
que chaves derivadas para diferentes propósitos possam colidir.

As OPKs têm tratamento especial: cada uma é usada uma única vez e
apagada de ambos os lados após a primeira mensagem. Esta é a base
da forward secrecy do sistema.

## 3. Modelo de segurança

### 3.1. Modelo de adversário

O sistema é desenhado contra dois tipos de adversário, ambos
previstos no enunciado:

**Atacante de rede ativo (MITM).** Tem acesso total ao tráfego TCP
entre cliente e servidor: Pode ler, modificar, descartar e
reenviar pacotes. Não tem acesso às chaves privadas do servidor
nem dos utilizadores.

**Servidor honest-but-curious.** O servidor é confiável para
encaminhar mensagens e gerir identidades, mas assume-se que pode
tentar ler ou inferir o conteúdo das comunicações que intermedeia.
Pode também tentar substituir chaves nas respostas a pedidos como
`getkey`.

Adicionalmente, considera-se o caso de **comprometimento futuro de
chaves de longa duração** (Identity Key de um utilizador) para
discutir as garantias de forward secrecy.

Estão **fora do modelo** os seguintes cenários: comprometimento do
dispositivo do utilizador (que daria acesso direto à password e às
chaves locais), análise de tráfego e um servidor ativamente malicioso na
emissão de certificados (vs apenas curioso a observá-los).

### 3.2. Primitivas criptográficas escolhidas

**Cifra simétrica — AES-256-GCM.** Modo AEAD: cifragem e
autenticação num só passo, sem padding (sem padding oracle
attacks). Suporta AAD, que usamos para anti-replay.
AES-CBC+HMAC foi descartado por ser mais complexo e propenso a erros.

**Troca de chaves — X25519 (ECDH em Curve25519).** Chaves de
32 bytes, performance excelente, resistente a side-channel
attacks por design. Curva escolhida sem parâmetros suspeitos.
Descartado DH clássico (chaves grandes) e P-256 (parâmetros
NIST questionados).

**Assinaturas — Ed25519.** Determinístico (não depende de RNG
seguro a cada assinatura, ao contrário do ECDSA), rápido, e usa
a mesma família que X25519.

**Derivação de chaves — HKDF-SHA256.** Standard para derivar
múltiplas chaves a partir de um segredo partilhado. Usamos
*info strings* (`"chat-session-v1"`, `"x3dh-msg-v1"`) para
separar domínios criptográficos.

**Hash de password — Scrypt (`N=2^14, r=8, p=1`).** Memory-hard:
ataques massivos com GPUs/ASICs ficam desproporcionalmente
caros.

**Protocolo de estabelecimento de sessão — X3DH com OPK.**
Inspirado no Signal Protocol. Combina três trocas DH (chave
efémera do emissor contra IK, SPK e OPK do destinatário). A OPK
é descartável (apagada de ambos os lados após uso) o que garante
forward secrecy mesmo perante comprometimento futuro de chaves
de longa duração. Em ausência de OPKs disponíveis, cai para
duas DHs (IK + SPK), mantendo confidencialidade mas perdendo
essa camada extra.

### 3.3. Garantias de segurança

**Confidencialidade do conteúdo (E2EE).** O conteúdo das
mensagens é cifrado com AES-GCM usando uma chave derivada das
três (ou duas) trocas DH do X3DH. Apenas o emissor e o
destinatário podem decifrar. O servidor encaminha um `payload`
opaco (não consegue ler nem inferir o conteúdo).

**Integridade.** A tag GCM de 128 bits rejeita qualquer alteração
do ciphertext em trânsito. No canal cliente-servidor, a AAD
inclui o número de sequência, ligando cada mensagem à sua
posição no fluxo.

**Autenticidade do emissor.** Cada mensagem E2EE é assinada com
a Identity Key Ed25519 do emissor. O destinatário verifica a
assinatura antes de decifrar.

**Autenticidade da identidade dos pares.** O servidor age como CA
e emite certificados que ligam username a chaves públicas. O
cliente valida o certificado em cada `getkey`: assinatura da CA,
username correto e validade temporal.

**Confidencialidade da password.** A password nunca sai do
cliente. Apenas o hash Scrypt é enviado durante o login,
calculado com salt obtido previamente do servidor.

**Forward secrecy.** Quando uma mensagem usa OPK, mesmo o
comprometimento futuro da Identity Key do destinatário não
permite decifrá-la, porque a OPK já foi destruída de ambos os
lados.

**Proteção contra replay.** No canal cliente-servidor, cada lado
mantém contadores de sequência por direção, incluídos como AAD
no AES-GCM. Mensagens fora de ordem ou repetidas são rejeitadas;
qualquer tentativa de alterar o número de sequência em trânsito
quebra a autenticação GCM.

### 3.4. Vulnerabilidades identificadas e corrigidas

## 4. Limitações e melhorias futuras

# S6


### Problema:
Qual o impacto de se considerar um *NONCE* fixo (e.g. tudo `0`)? Que implicações terá essa prática na segurança da cifra?

### Resposta:
**Repetição de Cifragens**: Com um NONCE fixo, a cifra produzirá a mesma saída para uma dada entrada e chave. Isso pode revelar padrões no texto cifrado e permitir ataques de repetição.

**Vulnerabilidade a Manipulações**: Com um NONCE fixo, um adversário pode substituir partes do texto cifrado por outras partes e, ao decifrar, obterá resultados imprevisíveis.



### Problema

Qual o impacto de utilizar o programa `chacha20_int_attck.py` nos criptogramas produzidos pelos programas `cfich_aes_cbc.py` e `cfich_aes_ctr.py`? Comente/justifique a resposta.

### Resposta
No modo CBC, a cifragem de cada bloco depende do bloco anterior, o que significa que uma alteração em um bloco de texto cifrado afetaria todos os blocos seguintes.

No modo CTR, a cifra de bloco é combinada com um contador para gerar um keystream, que é então combinado com o texto decifrado. Como cada bloco é independente um do outro, uma alteração em um bloco de texto cifrado não afetaria outros blocos.

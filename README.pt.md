<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <strong>Português</strong> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Tradução sincronizada com `README.md` (cânone em inglês), em vigor em 2026-12-12.

# vidi-node — a biblioteca de node e consenso da cadeia VIDI

Este repositório guarda os dois programas que fazem de VIDI uma cadeia: **`tnet-core`**, a biblioteca que define as regras (o que é um bloco válido, como taxas e recompensas são calculadas, como o estado muda), e **`vidid-genesis`**, o binário de node que executa essas regras — aceita blocos, atende clientes e delega o trabalho de GPU da verificação. Lido de cima a baixo, este arquivo descreve o que é a cadeia e como rodar uma.

## 1. Conceito central

VIDI é uma moeda de lançamento justo cuja prova de trabalho é **inferência int8 real de um modelo de linguagem** (a matemática vive no [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); o miner vive no [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Um bloco afirma "este trabalho de GPU foi feito e produziu exatamente estas saídas". O trabalho do node é decidir — para cada claim — se isso é verdade, sem confiar em quem afirma:

1. **Camadas baratas primeiro.** Estrutura, alturas, assinaturas, tabelas de taxas, alvos de dificuldade — tudo que dá para conferir sem GPU é conferido antes que qualquer coisa cara aconteça.
2. **A camada cara é recalculada, não acreditada.** A inferência é executada de novo por endpoints verificadores de GPU independentes (o comitê de verificação); um bloco só é aceito quando endpoints distintos suficientes, atribuídos por assinatura, votam PASS sobre os mesmos tokens e digests.
3. **Tudo é fail-closed.** Uma falha de parse, um timeout, um quórum perdido, um registro de ledger rasgado — toda anomalia recusa ruidosamente em vez de adivinhar. Quórum de verificação abaixo do tamanho do comitê significa que um bloco *não* é aceito, nunca "aceitado mesmo assim".

As recompensas são fixadas pelo protocolo, não pela opinião deste código: 70% de cada bloco vão para o miner, 30% para os stakers, 0% para desenvolvedores — para sempre. A coinbase é *derivada da altura do bloco*, não carregada dentro do bloco, então não há nada num bloco que um miner mentiroso possa inflar.

## 2. Como um bloco nasce

```
miner finds a hit ──► submits to a node (RPC "hit", or gossip MSG_HIT)
                          │
                          ▼
            cheap validation (phase 1): structure · heights ·
            signatures · fee schedule · difficulty target
                          │ pass
                          ▼
        GPU verify delegation: the node dials its configured
        verifier endpoints and re-runs the inference; each
        endpoint answers with a SIGNED verdict
                          │
                          ▼
        quorum: ≥ N distinct signer keys vote PASS on the
        same outputs (divergent votes = typed alarm, not silence)
                          │ pass
                          ▼
        commit: ledger append (fsync) BEFORE any memory swap,
        index double-fsync, mempool settlement, gossip relay
```

Toda seta que pode falhar, falha fechada: um endpoint lento ou morto percorre a cadeia de endpoints; um quórum que nunca completa deixa o bloco honestamente sem julgamento (o miner tenta de novo; nada é riscado por engano).

## 3. Os crates

| crate | papel em uma linha |
|---|---|
| `crates/tnet-core/` | **As regras.** Formato de bloco, serialização canônica, divisão de coinbase (70/30), máquina de estados de staking, retarget de dificuldade v1/v2, governança, codecs de wire, KATs de texto (`vectors/tnet-core/`, `include_str!` em tempo de compilação) |
| `crates/tnet-node/` | **A máquina.** O binário `vidid-genesis`: gossip, ledger binário (VLDG), RPC, o serviço de verificação de GPU, snapshots, provas de estado |
| `crates/f1-diff/` | **A sombra.** Um ledger de testes diferenciais independente (uma sombra mais ampla dos folds de estado + uma identidade global de conservação que fica negativa ruidosamente se algum dia valor for cunhado); só de teste, nunca linkado no node |
| `crates/tnet-second-impl/` | **A segunda implementação.** Uma re-derivação deliberadamente ingênua por conta dos folds de estado, construída standalone (não é membro do workspace) e cruzada contra o `tnet-core` por testes diferenciais — a sombra do ledger completo vive no `f1-diff` |
| `crates/bench-cpu/` | Arnês de medição de CPU (dados sintéticos, sem cadeia, sem rede) |

O `tnet-core` depende do `pow2-pcg64` do workspace irmão [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — um caminho relativo dentro do monorepo de desenvolvimento, uma dependência git cravada por tag nos repositórios standalone publicados. Até que a exportação standalone mude isso, um clone standalone resolve o caminho por meio de um checkout de `vidi-kernels` ao lado deste repositório (a CI faz o mesmo).

## 4. O modelo de confiança da verificação (o teto honesto)

A inferência de um bloco é recalculada por endpoints verificadores de GPU; o node que aceita compara os resultados assinados dos endpoints com os tokens que o bloco comita e o digest dos logits. O node que aceita não executa o modelo de novo por si mesmo. A segurança repousa, portanto, em pelo menos um endpoint consultado que recalcule honestamente; com `committee>=2`, a aceitação exige votos PASS assinados de N endpoints distintos. Assinaturas de endpoint vinculam *quem* respondeu, não que a resposta foi recalculada — um endpoint malicioso que ecoe os valores comitados pelo bloco passaria por um node que confia nele. Operadores que rodam o próprio verificador ganham autoverificação; o padrão no deploy é um único endpoint. Este é o teto honesto da verificação delegada: as respostas são atribuíveis e o trabalho pode ser reexecutado de forma independente — não é trustless.

Referências de seção (spec §N) citam a spec de genesis da mainnet interna v0.3 (2026-11-17, não publicada); toda semântica referenciada fica cravada neste repositório por testes, KATs e as âncoras de censo/impressão digital.

## 5. Início rápido: um node de rascunho em um minuto

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

O banner anuncia a identidade da rede, a âncora de genesis (`anchor=6eb7f8a6602e234e`) e a linha de escuta RPC — essa última linha é o cheque de vida. `--selftest --mode solo` roda o autoteste de inicialização (`anchor OK`) e sai. Para uma malha de vários nodes, inicie um node ordering e junte followers a ele com `--peer` (veja `--gossip` abaixo) — a mesma linha de inicialização que os inícios rápidos do [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) e do [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) usam. As tabelas de flags e de variáveis de ambiente abaixo são toda a superfície de operação.

## 6. Operando o node (vidid-genesis)

Flags de inicialização (cada uma recebe um valor, salvo indicação):

| flag | significado |
|---|---|
| `--mode` | **obrigatória** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (a face pruned; a recuperação por snapshot atualiza os joins archive/pruned) |
| `--data` | datadir (criado se faltar; WAL + ledger vivem aqui) |
| `--rpc` | endereço de escuta RPC newline-JSON (padrão `127.0.0.1:9211`) |
| `--gossip` | endereço de escuta gossip; repita `--peer <addr>` para se juntar a peers existentes |
| `--miner-rpc` | endpoint do serviço de verificação de GPU que o node consulta |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool de endpoints verificadores, hosts permitidos, mapa por altura e o tamanho do comitê N (uma aceitação exige votos PASS assinados de N endpoints distintos; padrão 2 — `--verify-committee 1` mantém explicitamente o caminho serial legado, que continua exigindo um veredito assinado) |
| `--selftest` | face de autoteste na inicialização |
| `--convert-ledger` | face de conversão do ledger legado |
| `--version` / `-V` | imprime a linha de versão do build |

Variáveis de ambiente (todas opcionais; sem valor = padrões):

| variável | significado |
|---|---|
| `TN_TEST_SKIP_GPU` | roda o stack de verificação de GPU no seu portão de teste só-CPU (drills de réplica e CI; nodes de produção nunca setam isto) |
| `TN_REPLAY_ENFORCE` | aplicação da ligação de replay — `0` é uma **válvula de escape de só-relatório** (violações são registradas, não rejeitadas; use-a para reabrir um datadir de teste numa árvore reiniciada). Sem valor/outro = aplicado: uma linha repetida que viole sua ligação rejeita o replay. A linha de inicialização anuncia a face resolvida |
| `TN_EXPECT_NETWORK` | id de rede esperada — recusa-se a iniciar (fail-closed) se a cadeia responder com outra |
| `TN_VERIFY_QUIET_SECS` | timeout de leitura dos endpoints verificadores em segundos (a janela quieta antes de um endpoint ser declarado morto; um orçamento total por chamada o sustenta, para que um endpoint que pinga devagar não possa segurar a aceitação para sempre) |
| `TN_VERIFY_TOTAL_SECS` | orçamento total de relógio de parede para uma chamada de verificação de endpoint verificador (padrão `600`) — a janela quieta é a face por leitura dentro dela; um endpoint que pinga devagar não pode segurar a aceitação além do total. Um `0` literal esgota o orçamento de cada chamada imediatamente (face de teste) |
| `TN_RPC_MAX_CONNS` | teto de conexões simultâneas do RPC do node (padrão 64; gossip tem seus próprios limites) |
| `TN_RPC_MAX_CONNS_PER_IP` | teto do RPC do node por IP de origem (padrão 16 — uma casa atrás de NAT com conexões hit em andamento mais consultas de tip precisa da folga) |
| `TN_HIT_HEARTBEAT` | presença ativa a thread de batimento de hit (a linha de vida de re-cálculo da verificação) |
| `TN_REAL_LEDGER` | face de auditoria: varre o ledger vivo atrás de violações de ligação, só-relatório |

Layout do datadir (relativo a `--data`):

| arquivo | conteúdos |
|---|---|
| `genesis_ledger.vldg` | o ledger binário (formato de registro VLDG, com fsync por bloco) |
| `genesis_ledger.jsonl` | face de ledger line-JSON legada (era v0.2 / ferramentas de auditoria) |
| `wal.jsonl` | write-ahead log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | contabilidade de snapshots (partes de snapshot em chunks caem em `snapshot_parts/`) |

O RPC é o mesmo protocolo newline-JSON que o SDK fala — `tip` / `acct` / `pool` / `submit` / `template` / `status` mais o verbo de aceitação voltado ao miner `hit`; veja o [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) para um passeio de cliente. Não há flag `--help`: um argumento desconhecido é recusado ruidosamente, pelo nome (`vidid-genesis: unknown arg …`, código de saída 2) — a tabela de flags acima é a superfície autoritativa.

## 7. As faces fail-closed

1. **A ordem de durabilidade é imposta, não esperada.** O append no ledger faz fsync antes de qualquer troca de memória; a WAL do mempool faz fsync antes da mutação do pool; a escrita de índice por bloco faz fsync depois do ledger (dados antes do índice). Um último registro de ledger rasgado é colocado em quarentena byte a byte em `.vldg.corrupt` e a cadeia trunca para o prefixo verificado — corrupção no meio do arquivo, em vez disso, recusa a inicialização ruidosamente.
2. **Peers não podem mover o estado.** Os portões de relay rodam antes de qualquer mudança de estado; cada bloco candidato é aplicado a uma projeção clonada e só é comitado depois que todo portão passa; lotes de fork precisam ser contíguos antes da indexação; a profundidade de reorg é limitada.
3. **Entradas de wire são limitadas antes de serem parseadas.** O transporte corta primeiro (tamanho de frame, de linha, de chunk, de bloco), contagens são checadas contra cabeçalhos, tipos/tags/flags desconhecidos falham fechados com erros nomeados — cravados exaustivamente por drills de entradas hostis e corpora de fuzz.
4. **Votos são contados por chave de assinante, não por endpoint.** PASS duplicado de uma mesma chave em dois endpoints é observado mas nunca contado; vereditos não podem ser repetidos entre alturas (a altura está dentro do preimage da assinatura).
5. **Crescimento sem limites é evitado.** Mempool, tabelas de peers, tabelas de participação e de pack, staging de snapshots, caches — todo acumulador é limitado com evicção determinística.

## 8. Construir e testar

```sh
cargo test --release
```

O workspace constrói a partir de um clone fresco — os KATs de texto estão commitados e não são necessários pesos de modelo nem vetores gerados. Os crates diferenciais rodam standalone: `cargo test -p f1-diff` e, do diretório dele mesmo, `cargo test -p tnet-second-impl`.

Tokens de testnet não têm valor.

## Licença

Apache-2.0 — veja [`LICENSE`](LICENSE).

**Se você usa este código**, o Apache-2.0 permite usar, modificar e redistribuir — inclusive em produtos closed-source e comerciais — sem publicar suas próprias alterações. Em troca, mantenha a atribuição visível: distribua a [`LICENSE`](LICENSE) junto com o código, mantenha os avisos de copyright/SPDX nos arquivos-fonte, mantenha o conteúdo de `NOTICE`, e marque os arquivos que você alterou. Você não precisa creditar a VIDI na interface do seu produto ou no marketing; a obrigação recai sobre o código distribuído. Você não pode usar o nome ou o logo VIDI como se o seu produto fosse oficial.

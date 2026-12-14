<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <strong>Italiano</strong> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Traduzione sincronizzata con `README.md` (canone inglese), aggiornata al 2026-12-12.

# vidi-node — la libreria di node e consenso della catena VIDI

Questo repository contiene i due programmi che fanno di VIDI una catena: **`tnet-core`**, la libreria che definisce le regole (cos'è un blocco valido, come si calcolano commissioni e ricompense, come cambia lo stato), e **`vidid-genesis`**, il binario del node che esegue quelle regole — accetta blocchi, serve i client e delega il lavoro GPU della verifica. Letto dall'alto in basso, questo file descrive cos'è la catena e come eseguirne una.

## 1. Concetto centrale

VIDI è una coin a lancio equo la cui proof of work è **vera inferenza int8 di un modello di linguaggio** (la matematica vive in [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); il miner vive in [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Un blocco afferma "questo lavoro GPU è stato fatto e ha prodotto esattamente questi output". Il compito del node è decidere — per ogni claim — se è vero, senza fidarsi di chi lo afferma:

1. **Prima i layer economici.** Struttura, altezze, firme, schemi di commissioni, obiettivi di difficoltà — tutto ciò che si può controllare senza GPU viene controllato prima che accada qualcosa di costoso.
2. **Il layer costoso viene ricalcolato, non creduto.** L'inferenza viene rieseguita da endpoint verificatori GPU indipendenti (il comitato di verifica); un blocco viene accettato solo quando abbastanza endpoint distinti, attribuiti per firma, votano PASS sugli stessi token e digest.
3. **Tutto è fail-closed.** Un errore di parse, un timeout, un quorum mancato, un record di ledger strappato — ogni anomalia si rifiuta rumorosamente invece di indovinare. Un quorum di verifica sotto la dimensione del comitato significa che un blocco *non* viene accettato, mai "accettato comunque".

Le ricompense sono fissate dal protocollo, non dall'opinione di questo codice: 70% di ogni blocco va al miner, 30% agli staker, 0% agli sviluppatori — per sempre. La coinbase è *derivata dall'altezza del blocco*, non trasportata dentro il blocco, così non c'è nulla in un blocco che un miner bugiardo possa gonfiare.

## 2. Come nasce un blocco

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

Ogni freccia che può fallire fallisce in modo chiuso: un endpoint lento o morto percorre la catena degli endpoint; un quorum che non arriva mai a compiersi lascia il blocco onestamente non giudicato (il miner riprova; niente viene cancellato per errore).

## 3. Le crate

| crate | ruolo in una riga |
|---|---|
| `crates/tnet-core/` | **Le regole.** Formato del blocco, serializzazione canonica, split della coinbase (70/30), macchina a stati dello staking, retarget della difficoltà v1/v2, governance, codec wire, KAT di testo (`vectors/tnet-core/`, `include_str!` al momento della compilazione) |
| `crates/tnet-node/` | **La macchina.** Il binario `vidid-genesis`: gossip, ledger binario (VLDG), RPC, il servizio di verifica GPU, snapshot, proof di stato |
| `crates/f1-diff/` | **L'ombra.** Un ledger di test differenziali indipendente (un'ombra più larga dei fold di stato + un'identità di conservazione globale che va in negativo rumorosamente se mai viene coniato valore); solo per test, mai linkato nel node |
| `crates/tnet-second-impl/` | **La seconda implementazione.** Una ri-derivazione deliberatamente ingenua per account dei fold di stato, costruita standalone (non è un membro del workspace) e controverificata contro `tnet-core` con test differenziali — l'ombra dell'intero ledger vive in `f1-diff` |
| `crates/bench-cpu/` | Imbracatura di misura CPU (dati sintetici, niente catena, niente rete) |

`tnet-core` dipende da `pow2-pcg64` dal workspace gemello [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — un percorso relativo dentro il monorepo di sviluppo, una dipendenza git fissata per tag nei repository standalone pubblicati. Finché l'export autonomo non commuta, un clone autonomo risolve il percorso tramite un checkout di `vidi-kernels` accanto a questo repository (la CI fa lo stesso).

## 4. Il modello di fiducia della verifica (il tetto onesto)

L'inferenza di un blocco viene ricalcolata da endpoint verificatori GPU; il node che accetta confronta i risultati firmati degli endpoint con i token che il blocco committa e il digest dei logits. Il node che accetta non riesegue il modello da solo. La sicurezza poggia quindi su almeno un endpoint interrogato che ricalcoli onestamente; con `committee>=2`, l'accettazione richiede voti PASS firmati di N endpoint distinti. Le firme degli endpoint vincolano *chi* ha risposto, non che la risposta sia stata ricalcolata — un endpoint malevolo che rimandi gli stessi valori commessi dal blocco passerebbe presso un node che gli si fida. Gli operatori che fanno girare il proprio verificatore ottengono autoverifica; il default al deploy è un singolo endpoint. Questo è il tetto onesto della verifica delegata: le risposte sono attribuibili e il lavoro è rieseguibile in modo indipendente — non è trustless.

I riferimenti alle sezioni (spec §N) citano la spec di genesis mainnet interna v0.3 (2026-11-17, non pubblicata); ogni semantica referenziata è fissata in questo repository da test, KAT e le ancore di censimento/impronta.

## 5. Avvio rapido: un node monouso in un minuto

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Il banner annuncia l'identità della rete, l'ancora di genesis (`anchor=6eb7f8a6602e234e`) e la riga di ascolto RPC — quest'ultima riga è il controllo di vitalità. `--selftest --mode solo` esegue l'autotest all'avvio (`anchor OK`) ed esce. Per una maglia multi-node, avvia un node ordering e unisci follower ad esso con `--peer` (vedi `--gossip` sotto) — la stessa riga di avvio che usano gli avvii rapidi di [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) e [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Le tabelle dei flag e delle variabili d'ambiente sotto sono l'intera superficie operativa.

## 6. Operare il node (vidid-genesis)

Flag di avvio (ognuno prende un valore salvo indicazione):

| flag | significato |
|---|---|
| `--mode` | **obbligatorio** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (la faccia pruned; il recupero via snapshot aggiorna i join archive/pruned) |
| `--data` | datadir (creato se manca; WAL + ledger vivono qui) |
| `--rpc` | indirizzo di ascolto RPC newline-JSON (default `127.0.0.1:9211`) |
| `--gossip` | indirizzo di ascolto gossip; ripeti `--peer <addr>` per unirti a peer esistenti |
| `--miner-rpc` | endpoint del servizio di verifica GPU che il node interroga |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool di endpoint verificatori, host consentiti, mappa per altezza e la dimensione del comitato N (un'accettazione richiede voti PASS firmati di N endpoint distinti; default 2 — `--verify-committee 1` mantiene esplicitamente il percorso seriale legacy, che continua a richiedere un verdetto firmato) |
| `--selftest` | faccia di autotest all'avvio |
| `--convert-ledger` | faccia di conversione del ledger legacy |
| `--version` / `-V` | stampa la riga di versione della build |

Variabili d'ambiente (tutte facoltative; non impostata = default):

| variabile | significato |
|---|---|
| `TN_TEST_SKIP_GPU` | fa girare lo stack di verifica GPU nel suo gate di test solo-CPU (drill di replica e CI; i node di produzione non lo impostano mai) |
| `TN_REPLAY_ENFORCE` | applicazione del vincolo di replay — `0` è una **via di fuga solo-report** (le violazioni vengono registrate nel log, non rifiutate; usalo per riaprire un datadir di test su un albero riavviato). Non impostata/altro = applicato: una riga riprodotta che viola il suo vincolo rifiuta il replay. La riga di avvio annuncia la faccia risolta |
| `TN_EXPECT_NETWORK` | id di rete attesa — si rifiuta di partire (fail-closed) se la catena risponde con un'altra |
| `TN_VERIFY_QUIET_SECS` | timeout di lettura degli endpoint verificatori in secondi (la finestra silenziosa prima che un endpoint sia giudicato morto; un budget totale per chiamata lo rafforza, così un endpoint che colaccha piano non può trattenere l'accettazione per sempre) |
| `TN_VERIFY_TOTAL_SECS` | budget totale a tempo di muro per una chiamata di verifica di un endpoint verificatore (default `600`) — la finestra silenziosa è la faccia per lettura al suo interno; un endpoint che colaccha piano non può trattenere l'accettazione oltre il totale. Un `0` letterale esaurisce immediatamente il budget di ogni chiamata (faccia di test) |
| `TN_RPC_MAX_CONNS` | limite di connessioni simultanee del RPC del node (default 64; gossip ha i suoi limiti) |
| `TN_RPC_MAX_CONNS_PER_IP` | limite del RPC del node per IP sorgente (default 16 — una rete domestica dietro NAT con connessioni hit in corso più sondaggi di tip ha bisogno del margine) |
| `TN_HIT_HEARTBEAT` | la sua presenza attiva il thread di battito del hit (la riga di vitalità del ricalcolo di verifica) |
| `TN_REAL_LEDGER` | faccia di audit: scansione del ledger vivo alla ricerca di violazioni del vincolo, solo-report |

Layout del datadir (relativo a `--data`):

| file | contenuti |
|---|---|
| `genesis_ledger.vldg` | il ledger binario (formato di record VLDG, con fsync per blocco) |
| `genesis_ledger.jsonl` | faccia di ledger line-JSON legacy (era v0.2 / strumenti di audit) |
| `wal.jsonl` | write-ahead log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | contabilità degli snapshot (le parti di snapshot a blocchi atterrano in `snapshot_parts/`) |

L'RPC è lo stesso protocollo newline-JSON che parla l'SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` più il verbo di accettazione rivolto al miner `hit`; vedi [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) per un giro lato client. Non esiste un flag `--help`: un argomento sconosciuto viene rifiutato rumorosamente, per nome (`vidid-genesis: unknown arg …`, codice d'uscita 2) — la tabella dei flag qui sopra è la superficie autorevole.

## 7. Le facce fail-closed

1. **L'ordine di durabilità è imposto, non sperato.** L'append nel ledger fa fsync prima di qualsiasi scambio di memoria; la WAL del mempool fa fsync prima della mutazione del pool; la scrittura dell'indice per blocco fa fsync dopo il ledger (dati prima dell'indice). Un ultimo record di ledger strappato viene messo in quarantena byte per byte in `.vldg.corrupt` e la catena si tronca al prefisso verificato — una corruzione a metà file, invece, rifiuta rumorosamente l'avvio.
2. **I peer non possono muovere lo stato.** I gate di relay girano prima di qualsiasi cambio di stato; ogni blocco candidato viene applicato a una proiezione clonata e committato solo dopo che ogni gate è passato; i lotti di fork devono essere contigui prima dell'indicizzazione; la profondità di reorg è limitata.
3. **Gli input wire sono limitati prima di essere analizzati.** Il trasporto taglia prima (dimensione di frame, riga, chunk, blocco), i conteggi vengono controllati contro gli header, tipi/tag/flag sconosciuti falliscono in modo chiuso con errori con nome — fissati in modo esaustivo da drill di input ostili e corpora di fuzz.
4. **I voti si contano per chiave del firmatario, non per endpoint.** Un PASS duplicato della stessa chiave su due endpoint viene osservato ma mai contato; i verdetti non possono essere riprodotti tra altezze (l'altezza è dentro il preimage della firma).
5. **La crescita illimitata è impedita.** Mempool, tabelle dei peer, tabelle di partecipazione e di pack, staging degli snapshot, cache — ogni accumulatore è limitato con evizione deterministica.

## 8. Costruire e testare

```sh
cargo test --release
```

Il workspace si costruisce da un clone fresco — i KAT di testo sono committati e non servono pesi di modello né vettori generati. Le crate differenziali girano standalone: `cargo test -p f1-diff` e, dalla sua stessa directory, `cargo test -p tnet-second-impl`.

I token del testnet non hanno valore.

## Licenza

Apache-2.0 — vedi [`LICENSE`](LICENSE).

**Se usi questo codice**, Apache-2.0 ti permette di usarlo, modificarlo e ridistribuirlo — anche in prodotti closed-source e commerciali — senza pubblicare le tue modifiche. In cambio, mantieni visibile l'attribuzione: distribuisci la [`LICENSE`](LICENSE) insieme al codice, mantieni le note copyright/SPDX nei file sorgente, mantieni i contenuti di `NOTICE`, e segnala i file che hai modificato. Non devi citare VIDI nell'interfaccia del tuo prodotto o nel marketing; l'obbligo si lega al codice distribuito. Non puoi usare il nome o il logo VIDI come se il tuo prodotto fosse ufficiale.

<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <strong>Nederlands</strong> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Vertaling gesynchroniseerd met `README.md` (Engelse canon), stand 2026-12-12.

# vidi-node — de node- en consensusbibliotheek van de VIDI-keten

Dit repository bevat de twee programma's die van VIDI een keten maken: **`tnet-core`**, de bibliotheek die de regels definieert (wat een geldig blok is, hoe fees en beloningen worden berekend, hoe de state verandert), en **`vidid-genesis`**, de node-binary die die regels uitvoert — hij neemt blokken aan, bedient clients en delegeert het GPU-werk van de verificatie. Van boven naar beneden gelezen, beschrijft dit bestand wat de keten is en hoe men er een draait.

## 1. Kernconcept

VIDI is een coin met eerlijke lancering waarvan de proof-of-work **echte int8-taalmodelinferentie** is (de wiskunde leeft in [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); de miner leeft in [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Een blok beweert "dit GPU-werk is gedaan en heeft precies deze outputs geproduceerd". De taak van de node is om voor elke claim te beslissen of dat waar is, zonder de claimer te vertrouwen:

1. **Goedkope lagen eerst.** Structuur, heights, handtekeningen, fee-schema's, moeilijkheidsdoelen — alles wat zonder GPU te controleren is, wordt gecontroleerd voordat er iets duurs gebeurt.
2. **De dure laag wordt opnieuw berekend, niet geloofd.** De inferentie wordt opnieuw uitgevoerd door onafhankelijke GPU-verifier-endpoints (het verify-committee); een blok wordt alleen geaccepteerd als genoeg verschillende, aan handtekeningen toegeschreven endpoints met PASS stemmen over dezelfde tokens en digests.
3. **Alles is fail-closed.** Een parsefout, een timeout, een gemist quorum, een gescheurd ledger-record — elke anomalie weigert luid in plaats van te gokken. Een verificatiequorum onder de committeegrootte betekent dat een blok *niet* wordt geaccepteerd, nooit "toch geaccepteerd".

De beloningen liggen vast bij het protocol, niet bij de mening van deze code: 70% van elk blok gaat naar de miner, 30% naar stakers, 0% naar ontwikkelaars — voor altijd. De coinbase wordt *afgeleid uit de blokhoogte*, niet meegedragen in het blok, dus er zit niets in een blok dat een liegende miner kan opblazen.

## 2. Hoe een blok geboren wordt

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

Elke pijl die kan falen, faalt fail-closed: een traag of dood endpoint loopt de endpoint-keten verder door; een quorum dat nooit afkomt laat het blok eerlijk beoordeeld onbeslist (de miner probeert het opnieuw; niets wordt ten onrechte geschrapt).

## 3. De crates

| crate | rol in één regel |
|---|---|
| `crates/tnet-core/` | **De regels.** Blokformaat, canonieke serialisatie, coinbase-split (70/30), staking-state-machine, moeilijkheids-retarget v1/v2, governance, wire-codecs, tekst-KATs (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **De machine.** De `vidid-genesis`-binary: gossip, binaire ledger (VLDG), RPC, de GPU-verifyservice, snapshots, state proofs |
| `crates/f1-diff/` | **De schaduw.** Een onafhankelijke differentiaaltest-ledger (een bredere schaduw van de state-folds plus een globale behoudidentiteit die luid negatief wordt als er ooit waarde wordt gecreëerd); alleen voor tests, nooit in de node gelinkt |
| `crates/tnet-second-impl/` | **De tweede implementatie.** Een opzettelijk naïeve herafleiding per account van de state-folds, standalone gebouwd (geen workspace-lid) en per differentiaaltest tegen `tnet-core` gecheckt — de volledige-ledger-schaduw leeft in `f1-diff` |
| `crates/bench-cpu/` | CPU-meet-harness (synthetische data, geen keten, geen netwerk) |

`tnet-core` hangt af van `pow2-pcg64` uit de zuster-workspace [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — een relatief pad in de ontwikkelmonorepo, een git-afhankelijkheid gepind op tag in de gepubliceerde standalone-repositories. Tot de standalone-export dat omzet, lost een standalone kloon het pad op via een `vidi-kernels`-checkout naast deze repository (de CI doet hetzelfde).

## 4. Het vertrouwensmodel van verificatie (het eerlijke plafond)

De inferentie van een blok wordt opnieuw berekend door GPU-verifier-endpoints; de accepterende node vergelijkt de ondertekende resultaten van de endpoints met de tokens en de logits-digest die het blok committeert. De accepterende node draait het model zelf niet opnieuw. Veiligheid berust dus op minstens één bevraagd endpoint dat eerlijk herberekent; met `committee>=2` vereist acceptatie ondertekende PASS-stemmen van N verschillende endpoints. Endpoint-handtekeningen binden *wie* antwoordde, niet dat het antwoord opnieuw berekend is — een kwaadwillend endpoint dat de gecommitteerde waarden van het blok terugkaatst zou een node passeren die het vertrouwt. Operators die hun eigen verifier draaien krijgen zelfverificatie; de default bij uitrol is één endpoint. Dit is het eerlijke plafond van gedelegeerde verificatie: antwoorden zijn attribueerbaar en het werk is onafhankelijk opnieuw uitvoerbaar — trustless is het niet.

Verwijzingen naar secties (spec §N) citeren de interne mainnet-genesis-spec v0.3 (2026-11-17, niet gepubliceerd); elke gerefereerde semantiek is in dit repository gepind door tests, KATs en de census/fingerprint-ankers.

## 5. Snelstart: een scratch-node in één minuut

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

De banner kondigt de netwerkidentiteit aan, het genesis-anker (`anchor=6eb7f8a6602e234e`) en de RPC-listenregel — die laatste regel is de liveness-check. `--selftest --mode solo` draait de zelftest bij het opstarten (`anchor OK`) en stopt. Voor een mesh van meerdere nodes start je een ordering-node en verbind je followers ermee via `--peer` (zie `--gossip` hieronder) — dezelfde boot-regel die de quickstarts van [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) en [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) gebruiken. De vlag- en omgevingstabellen hieronder zijn het volledige bedieningsoppervlak.

## 6. De node bedienen (vidid-genesis)

Boot-vlaggen (elke vlag neemt een waarde, tenzij anders vermeld):

| vlag | betekenis |
|---|---|
| `--mode` | **verplicht** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (de pruned-face; snapshot-catch-up upgradet archive/pruned-joins) |
| `--data` | datadir (aangemaakt als die ontbreekt; WAL + ledger leven hier) |
| `--rpc` | newline-JSON-RPC-listenadres (standaard `127.0.0.1:9211`) |
| `--gossip` | gossip-listenadres; herhaal `--peer <addr>` om aan bestaande peers mee te doen |
| `--miner-rpc` | GPU-verifyservice-endpoint dat de node bevraagt |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | verifier-endpoint-pool, toegestane hosts, map per hoogte en de committeegrootte N (acceptatie vereist ondertekende PASS-stemmen van N verschillende endpoints; standaard 2 — `--verify-committee 1` houdt expliciet het legacy-seriële pad aan, dat nog steeds een ondertekend verdict vereist) |
| `--selftest` | zelftest-face bij het opstarten |
| `--convert-ledger` | legacy-ledger-conversie-face |
| `--version` / `-V` | print de build-versieregel |

Omgevingsvariabelen (alle optioneel; niet gezet = standaarden):

| variabele | betekenis |
|---|---|
| `TN_TEST_SKIP_GPU` | draait de GPU-verifystack in zijn CPU-only-testgate (replica-drills en CI; productienodes zetten dit nooit) |
| `TN_REPLAY_ENFORCE` | handhaving van de replay-binding — `0` is een **report-only-vluchtweg** (schendingen worden gelogd, niet geweigerd; gebruik het om een test-datadir te heropenen op een opnieuw gestarte boom). Niet gezet/anders = gehandhaafd: een gereplayde rij die zijn binding schendt wijst de replay af. De boot-regel kondigt de opgeloste face aan |
| `TN_EXPECT_NETWORK` | verwachte netwerk-id — weigert te starten (fail-closed) als de keten met een andere antwoordt |
| `TN_VERIFY_QUIET_SECS` | leestimeout voor verifier-endpoints in seconden (het rustige venster voordat een endpoint dood wordt verklaard; een totaal budget per aanroep ondersteunt het, zodat een druppelend endpoint acceptatie nooit voor eeuwig kan vasthouden) |
| `TN_VERIFY_TOTAL_SECS` | totale wandklokbudget voor één verify-aanroep naar een verifier-endpoint (standaard `600`) — het rustige venster is de face per lezing erin; een druppelend endpoint kan acceptatie niet langer dan het totaal vasthouden. Een letterlijke `0` put het budget van elke aanroep onmiddellijk uit (test-face) |
| `TN_RPC_MAX_CONNS` | cap op gelijktijdige RPC-verbindingen van de node (standaard 64; gossip heeft zijn eigen grenzen) |
| `TN_RPC_MAX_CONNS_PER_IP` | cap op RPC van de node per bron-IP (standaard 16 — een NAT-huishouden met lopende hit-verbindingen plus tip-peilingen heeft die marge nodig) |
| `TN_HIT_HEARTBEAT` | aanwezigheid activeert de hit-heartbeat-thread (de verify-recompute-liveness-regel) |
| `TN_REAL_LEDGER` | audit-face: scant de live ledger op bindingsschendingen, report-only |

Datadir-indeling (relatief aan `--data`):

| bestand | inhoud |
|---|---|
| `genesis_ledger.vldg` | de binaire ledger (VLDG-recordformaat, per blok gefsyncd) |
| `genesis_ledger.jsonl` | legacy-line-JSON-ledger-face (v0.2-tijdperk / audit-tooling) |
| `wal.jsonl` | write-ahead log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | snapshot-boekhouding (gechunkte snapshot-parts landen in `snapshot_parts/`) |

De RPC is hetzelfde newline-JSON-protocol dat het SDK spreekt — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus het miner-gerichte accept-verb `hit`; zie [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) voor een clientwandeling. Er is geen `--help`-vlag: een onbekend argument wordt luid bij naam geweigerd (`vidid-genesis: unknown arg …`, exit 2) — de vlaggentabel hierboven is het autoritaire oppervlak.

## 7. De fail-closed-faces

1. **De duurzaamheidsvolgorde wordt afgedwongen, niet gehoopt.** De ledger-append fsynced vóór elke memory-swap; de mempool-WAL fsynced vóór de pool-mutatie; de per-blok-indexwrite fsynced ná de ledger (data vóór index). Een gescheurd laatste ledger-record wordt byte-exact in quarantaine geplaatst naar `.vldg.corrupt` en de keten kapt af tot het geverifieerde prefix — corruptie midden in het bestand weigert daarentegen luid de boot.
2. **Peers kunnen de state niet verplaatsen.** Relay-gates draaien vóór elke stateverandering; elk kandidaatblok wordt toegepast op een gekloonde projectie en pas gecommitteerd nadat elke gate is geslaagd; fork-batches moeten aaneengesloten zijn vóór het indexeren; de reorg-diepte is afgekapd.
3. **Wire-ingangen worden begrensd voordat ze worden geparsed.** Het transport kapte eerst (frame-, line-, chunk-, blokgrootte), tellingen worden tegen headers gecheckt, onbekende soorten/tags/flags failen closed met benoemde fouten — uitputtend gepind door hostile-input-drills en fuzz-corpora.
4. **Stemmen worden per ondertekeningssleutel geteld, niet per endpoint.** Dubbele PASS van één sleutel bij twee endpoints wordt waargenomen maar nooit geteld; verdicts kunnen niet over hoogten heen worden gereplayed (de hoogte zit in het handtekening-preimage).
5. **Ongelimiteerde groei wordt voorkomen.** Mempool, peer-tabellen, deelname- en pack-tabellen, snapshot-staging, caches — elke accumulator is afgekapd met deterministische eviction.

## 8. Bouwen en testen

```sh
cargo test --release
```

De workspace bouwt vanuit een verse clone — de tekst-KATs zijn gecommit en er zijn geen modelgewichten of gegenereerde vectoren nodig. De differentiaalcrates draaien standalone: `cargo test -p f1-diff` en, vanuit zijn eigen directory, `cargo test -p tnet-second-impl`.

Testnet-tokens hebben geen waarde.

## Licentie

Apache-2.0 — zie [`LICENSE`](LICENSE).

**Als je deze code gebruikt**, staat Apache-2.0 je toe haar te gebruiken, aan te passen en te herdistribueren — ook in closed-source en commerciële producten — zonder je eigen wijzigingen te publiceren. In ruil daarvoor houd je de naamsvermelding zichtbaar: lever de [`LICENSE`](LICENSE) mee met de code, houd de copyright-/SPDX-kennisgevingen in de bronbestanden, houd de `NOTICE`-inhoud, en markeer de bestanden die je wijzigde. Je hoeft VIDI niet te crediteren in je product-UI of marketing; de verplichting zit aan de gedistribueerde code. Je mag de VIDI-naam of het logo niet gebruiken alsof jouw product officieel is.

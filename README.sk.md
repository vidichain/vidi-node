<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <strong>Slovenčina</strong> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> preklad synchronizovaný s `README.md` (anglický kánon), stav 2026-12-12.

# vidi-node — uzol a knižnica konsenzusu reťazca VIDI

Tento repozitár uchováva dva programy, ktoré robia z VIDI reťaz: **`tnet-core`**, knižnicu definujúcu pravidlá (čo je platný blok, ako sa počítajú poplatky a odmeny, ako sa mení stav), a **`vidid-genesis`**, binárku uzla, ktorá tieto pravidlá vykonáva — prijíma bloky, obsluhuje klientov a deleguje GPU prácu verifikácie. Prečítaný od začiatku do konca, tento súbor opisuje, čo je reťaz a ako spustiť vlastnú.

## 1. Základný koncept

VIDI je fair-launch coin, ktorej proof-of-work je **skutočná int8 inferencia jazykového modelu** (matematika žije v [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); miner žije v [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Blok tvrdí: „táto GPU práca bola vykonaná a vyprodukovala presne tieto výstupy". Úlohou uzla je rozhodnúť — pre každé tvrdenie — či je to pravda, bez dôvery tvrdiacemu:

1. **Najprv lacné vrstvy.** Štruktúra, výšky, podpisy, harmonogramy poplatkov, ciele obtiažnosti — všetko, čo sa dá overiť bez GPU, sa overuje skôr, než začne čokoľvek drahé.
2. **Drahá vrstva sa prepočítava, neverí sa jej.** Inferenciu znova prebehajú nezávislé endpointy verifikátora na GPU (komitét verifikácie); blok sa prijíma až keď dosť odlišných endpointov s atribúciou cez podpis hlasuje PASS na tých istých tokenoch a digestoch.
3. **Všetko zlyháva uzavreto (fail-closed).** Chyba parsovania, timeout, vynechanie kvóra, roztrhaný záznam ledgera — každá anomália hlasno odmietne namiesto hádania. Kvórum verifikácie pod veľkosťou komitétu znamená, že blok *nie je* prijatý, nikdy „prijatý aj tak".

Odmeny sú fixované protokolom, nie názorom tohto kódu: 70% každého bloku ide minerovi, 30% stakerom, 0% vývojárom — navždy. Coinbase je *odvodený z výšky bloku*, nie nesie sa v bloku, takže v bloku nie je nič, čo by klamár-miner mohol nafúknuť.

## 2. Ako sa rodí blok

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

Každá šípka, ktorá môže zlyhať, zlyháva uzavreto: pomalý alebo mŕtvy endpoint prechádza po reťazi endpointov ďalej; kvórum, ktoré sa nikdy nedokončí, necháva blok poctivo neosúdený (miner skúša znova; nič nie je odmietnuté omylom).

## 3. Crates

| crate | úloha v jednom riadku |
|---|---|
| `crates/tnet-core/` | **Pravidlá.** Formát bloku, kanonická serializácia, rozdelenie coinbase (70/30), stavový automat stakingu, retarget obtiažnosti v1/v2, governance, wire kodeky, textové KAT (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **Stroj.** Binárka `vidid-genesis`: gossip, binárny ledger (VLDG), RPC, služba GPU-verifikácie, snapshoty, dôkazy stavu |
| `crates/f1-diff/` | **Tieň.** Nezávislý ledger diferenciálnych testov (širší tieň foldov stavu + globálna identita zachovania, ktorá hlasno zájde do záporu, keby bola hodnota kedykoľvek vyrazená); iba na testy, nikdy sa nelinkuje do uzla |
| `crates/tnet-second-impl/` | **Druhá implementácia.** Zámerne naivné opätovné odvodenie foldov stavu na účet, postavené samostatne (nie je členom workspace) a krížovou kontrolou zladené s `tnet-core` — tieň plného ledgera žije v `f1-diff` |
| `crates/bench-cpu/` | Merací harness CPU (syntetické dáta, bez reťaze, bez siete) |

`tnet-core` závisí od `pow2-pcg64` zo susedného workspace [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — relatívna cesta vnútri vývojového monorepa a git závislosť pribitá tagom vo zverejnených samostatných repozitároch. Kým samostatný export to neprepne, samostatný klon rieši cestu cez checkout `vidi-kernels` vedľa tohto repozitára (CI robí to isté).

## 4. Model dôvery verifikácie (úprimný strop)

Inferencia bloku sa prepočítava endpointmi verifikátora na GPU; prijímajúci uzol porovnáva podpísané výsledky endpointov s tokenmi a digestom logits zakotvenými v bloku. Prijímajúci uzol sám model neprebehá. Bezpečnosť teda spočíva aspoň na jednom opýtanom endpointe, ktorý poctivo prepočítava; pri `committee>=2` prijatie vyžaduje podpísané hlasy PASS od N odlišných endpointov. Podpisy endpointov viažu *kto* odpovedal, nie to, že odpoveď bola prepočítaná — zlomyseľný endpoint, ktorý echom vracia zakotvené hodnoty bloku, prejde v uzle, ktorý mu verí. Operátori, ktorí prevádzkujú vlastného verifikátora, dostávajú samoverifikáciu; deploy-time predvolená hodnota je jeden endpoint. To je úprimný strop delegovanej verifikácie: odpovede sú atribuovateľné a práca je nezávisle znovu spustiteľná — nie je to trustless.

Odkazy na sekcie (špecifikácia §N) citujú internú špecifikáciu genesis mainnetu v0.3 (2026-11-17, nezverejnená); každá spomínaná sémantika je v tomto repozitári pribitá testami, KAT a kotvami sčítania/odtlačku.

## 5. Rýchly štart: uzol na skúšku za jednu minútu

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Banner ohlási identitu siete, kotvu genesis (`anchor=6eb7f8a6602e234e`) a riadok počúvania RPC — ten posledný riadok je kontrola živosti. `--selftest --mode solo` prebehne štartovací samotest (`anchor OK`) a skončí. Pre mesh viacerých uzlov spustite ordering uzol a pripojte k nemu nasledovníkov cez `--peer` (pozri `--gossip` nižšie) — ten istý štartovací riadok, ktorý používajú quickstarty [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) a [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Tabuľky príznakov a premenných prostredia nižšie sú úplný prevádzkový povrch.

## 6. Prevádzka uzla (vidid-genesis)

Štartovacie príznaky (každý berie hodnotu, pokiaľ nie je uvedené inak):

| príznak | význam |
|---|---|
| `--mode` | **povinný** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (režim pruned; doháňanie snapshotom zlepšuje pripájanie archive/pruned) |
| `--data` | datadir (vytvorí sa, ak chýba; WAL + ledger žijú tu) |
| `--rpc` | adresa počúvania newline-JSON RPC (predvolená `127.0.0.1:9211`) |
| `--gossip` | adresa počúvania gossip; opakujte `--peer <addr>`, aby ste sa pripojili k existujúcim peerom |
| `--miner-rpc` | endpoint služby GPU-verifikácie, ktorý uzol vyhľadáva |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool endpointov verifikátorov, povolení hostitelia, mapa podľa výšky a veľkosť komitétu N (prijatie vyžaduje podpísané hlasy PASS od N odlišných endpointov; predvolené 2 — `--verify-committee 1` výslovne ponecháva legacy sériovú cestu, naďalej vyžadujúc podpísaný verdikt) |
| `--selftest` | režim samotestu pri štarte |
| `--convert-ledger` | režim konverzie legacy ledgera |
| `--version` / `-V` | vypíše riadok verzie buildu |

Premenné prostredia (všetky voliteľné; nenastavené = predvolené):

| premenná | význam |
|---|---|
| `TN_TEST_SKIP_GPU` | prevádzať stack GPU-verifikácie v jeho testovacej bráne iba na CPU (cvičenia na replikách a CI; produkčné uzly to nikdy nenastavujú) |
| `TN_REPLAY_ENFORCE` | vynucovanie viazania replaya — `0` je **núdzový východ iba-hlásenie** (porušenia sa zapisujú do logu, neodmietajú; použite na znovuotvorenie testového datadiru na reštartovanom strome). Nenastavené/iné = vynucuje sa: replajovaný riadok, ktorý poruší svoje viazanie, odmietne replay. Štartovací riadok ohlási rozpoznaný režim |
| `TN_EXPECT_NETWORK` | očakávané id siete — odmietnuť štart (fail-closed), ak reťaz odpovie iným |
| `TN_VERIFY_QUIET_SECS` | timeout čítania endpointu verifikátora v sekundách (tiché okno, skôr než sa endpoint vyhlási za mŕtveho; v zálohe má celkový rozpočet na volanie, takže pomaly kvapkajúci endpoint nemôže držať prijatie navždy) |
| `TN_VERIFY_TOTAL_SECS` | celkový rozpočet reálneho času na jedno volanie verifikácie endpointu verifikátora (predvolené `600`) — tiché okno je vnútorný režim na-čítanie; pomaly kvapkajúci endpoint nemôže držať prijatie nad rámec celkovej hodnoty. Literál `0` okamžite nastaví nulový rozpočet každému volaniu (testovací režim) |
| `TN_RPC_MAX_CONNS` | limit súčasných spojení RPC uzla (predvolené 64; gossip má vlastné obmedzenia) |
| `TN_RPC_MAX_CONNS_PER_IP` | limit RPC uzla na zdrojovú IP (predvolené 16 — domácnosť za NAT-om s prebiehajúcimi spojeniami `hit` plus dotazy `tip` potrebuje túto rezervu) |
| `TN_HIT_HEARTBEAT` | prítomnosť zapína vlákno hit-heartbeat (riadok živosti verify-recompute) |
| `TN_REAL_LEDGER` | auditný režim: preskúmať živý ledger na porušenia viazania, iba-hlásenie |

Usporiadanie datadiru (relatívne k `--data`):

| súbor | obsah |
|---|---|
| `genesis_ledger.vldg` | binárny ledger (formát záznamov VLDG, fsync na blok) |
| `genesis_ledger.jsonl` | ledger v legacy line-JSON podobe (éra v0.2 / audítorské nástroje) |
| `wal.jsonl` | denník predbežného zápisu (WAL) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | účtovníctvo snapshotov (kúsky snapshotov pristávajú v `snapshot_parts/`) |

RPC je ten istý newline-JSON protokol, ktorým hovorí SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus prijímajúce sloveso `hit` pre minerov; prechod klienta — v [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Príznak `--help` neexistuje: neznámy argument sa hlasno odmieta menovite (`vidid-genesis: unknown arg …`, exit 2) — tabuľka príznakov vyššie je autoritatívny povrch.

## 7. Mechanizmy zlyhávajúce uzavreto

1. **Poradie odolnosti sa vynucuje, nespolieha sa naň.** Dopis do ledgera robí fsync pred akoukoľvek zámenou v pamäti; WAL mempoolu robí fsync pred mutáciou poolu; zápis indexu na blok robí fsync po ledgeri (dáta pred indexom). Roztrhaný posledný záznam ledgera sa karanténuje bajt po bajte do `.vldg.corrupt` a reťaz sa oreže na overenú predponu — poškodenie v strede súboru namiesto toho hlasno odmietne štart.
2. **Peeri nemôžu hýbať stavom.** Brány preposielania bežia pred akoukoľvek zmenou stavu; každý kandidátsky blok sa aplikuje na klonovanú projekciu a uloží sa až po prejdení všetkých brán; fork dávky musia byť súvislé pred indexovaním; hĺbka reorga je obmedzená.
3. **Wire vstupy sa ohraničujú skôr, než sa parsujú.** Najprv limity transportu (veľkosti frámu, riadku, kúsku, bloku), počty sa kontrolujú proti hlavičkám, neznáme kind/tag/flag zlyhávajú uzavreto s pomenovanými chybami — vyčerpávajúco pribité cvičeniami s nepriateľským vstupom a fuzz korpusmi.
4. **Hlasy sa počítajú podľa kľúča podpisujúceho, nie podľa endpointu.** Zdvojený PASS od jedného kľúča na dvoch endpointoch je pozorovaný, ale nikdy nepočítaný; verdikty sa nemôžu replajovať cez výšky (výška je vo vnútri preimage podpisu).
5. **Neobmedzený rast je vylúčený.** Mempool, tabuľky peerov, tabuľky účasti a pakov, staging snapshotov, cache — každý akumulátor je obmedzený deterministickým vyraďovaním.

## 8. Build a testy

```sh
cargo test --release
```

Workspace sa poskladá z čerstvého klonu — textové KAT sú odovzdané a modelové váhy ani generované vektory nie sú potrebné. Diferenciálne crates bežia samostatne: `cargo test -p f1-diff` a, z jeho vlastného adresára, `cargo test -p tnet-second-impl`.

Tokeny testnetu nemajú hodnotu.

## Licencia

Apache-2.0 — pozri [`LICENSE`](LICENSE).

**Ak tento kód používate**, Apache-2.0 vám umožňuje ho používať, upravovať a ďalej šíriť — vrátane uzavretého softvéru a komerčných produktov — bez publikovania vlastných zmien. Na oplátku udržujte uvedenie autora viditeľné: dodávajte [`LICENSE`](LICENSE) spolu s kódom, udržujte copyright/SPDX upozornenia v zdrojových súboroch, udržujte obsah `NOTICE` a označte súbory, ktoré ste zmenili. Nemusíte uvádzať VIDI v UI alebo marketingu svojho produktu; povinnosť sa viaže na distribúciu kódu. Nesmiete používať meno alebo logo VIDI, akoby bol váš produkt oficiálny.

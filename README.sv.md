<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <strong>Svenska</strong> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Översättning synkroniserad med `README.md` (engelsk kanon), status 2026-12-12.

# vidi-node — noden och konsensusbiblioteket i VIDI-kedjan

Detta förråd innehåller de två programmen som gör VIDI till en kedja: **`tnet-core`**,
biblioteket som definierar reglerna (vad ett giltigt block är, hur avgifter och
belöningar beräknas, hur tillståndet ändras), och **`vidid-genesis`**, nodbinären
som kör dessa regler — den tar emot block, betjänar klienter och delegerar
GPU-arbetet i verifieringen. Läst uppifrån och ner täcker den här filen vad
kedjan är och hur man kör en.

## 1. Kärnbegreppet

VIDI är ett mynt med rättvis lansering vars proof-of-work är **verklig int8-
språkmodellinferens** (matematiken bor i [`vidi-kernels`](https://github.com/vidichain/vidi-kernels);
minern bor i [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Ett block
hävdar "detta GPU-arbete utfördes och gav exakt dessa utdata". Nodens uppgift
är att avgöra — för varje påstående — om det stämmer, utan att lita på den som
hävdar det:

1. **Billiga lager först.** Struktur, höjder, signaturer, avgiftsscheman,
   svårighetsmål — allt som går att kontrollera utan en GPU kontrolleras innan
   något dyrt händer.
2. **Det dyra lagret räknas om, inte litas på.** Inferensen körs om av
   oberoende GPU-verifierarslutpunkter (verifieringskommittén); ett block
   accepteras bara när tillräckligt många distinkta, signaturattribuerade
   slutpunkter röstar PASS på samma tokens och digests.
3. **Allt är fail-closed.** Ett tolkningsfel, en timeout, en kvorummiss, en
   sönderriven liggarpost — varje avvikelse vägrar högljutt i stället för att
   gissa. Verifieringskvorum under kommitténs storlek betyder att ett block
   *inte* accepteras, aldrig "ändå accepterat".

Belöningar bestäms av protokollet, inte av den här kodens åsikt: 70% av varje
block går till gruvarbetaren, 30% till stakare, 0% till utvecklare — permanent.
Coinbase härleds *ur blockhöjden* i stället för att föras in i blocket, så det
finns inget i ett block som en lögnande gruvarbetare kan blåsa upp.

## 2. Hur ett block föds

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

Varje pil som kan misslyckas är fail-closed: en långsam eller död slutpunkt
leder vidare till nästa slutpunkt i kedjan; kvorum som aldrig fullbordas
lämnar blocket hederligt odömt (minern försöker igen; inget stryks i fel).

## 3. Crates

| crate | rollen i en mening |
|---|---|
| `crates/tnet-core/` | **Reglerna.** Blockformat, kanonisk serialisering, coinbase-delning (70/30), staking-tillståndsmaskin, svårighetsretarget v1/v2, styrning, wire-codecs, text-KAT:er (`vectors/tnet-core/`, inlästa med `include_str!` vid kompilering) |
| `crates/tnet-node/` | **Maskinen.** Binären `vidid-genesis`: gossip, binär liggare (VLDG), RPC, GPU-verifieringstjänsten, snapshots, tillståndsbevis |
| `crates/f1-diff/` | **Skuggan.** En oberoende differentiell testliggare (en bredare skugga av tillståndsfolderna + en global bevarandeidentitet som går högljutt negativ om värde någonsin präglas); endast för test, länkas aldrig in i noden |
| `crates/tnet-second-impl/` | **Den andra implementeringen.** En medvetet naiv per-konto-rederivering av tillståndsfolderna, byggd fristående (inte en workspace-medlem) och korskontrollerad mot `tnet-core` genom differentiell testning — hela liggarens skugga bor i `f1-diff` |
| `crates/bench-cpu/` | CPU-mätharness (syntetisk data, ingen kedja, inget nätverk) |

`tnet-core` är beroende av `pow2-pcg64` från syster-workspacet
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — en relativ
sökväg inuti utvecklingsmonorepot, ett git-beroende fäst vid tagg i de
publicerade fristående förråden. Tills den fristående exporten växlar över detta löser en fristående klon sökvägen via en `vidi-kernels`-checkout bredvid det här förrådet (CI gör samma sak).

## 4. Verifieringens förtroendemodell (den ärliga takhöjden)

Ett blocks inferens räknas om av GPU-verifierarslutpunkter; den accepterande
noden jämför slutpunkternas signerade resultat mot blockets committade tokens
och logits-digest. Den accepterande noden kör själv inte om modellen.
Säkerheten vilar därför på att åtminstone en frågad slutpunkt räknar om
ärligt; med `committee>=2` kräver accept N distinkta slutpunkters signerade
PASS-röster. Slutpunktssignaturer binder *vem* som svarade, inte att svaret
räknades om — en illvillig slutpunkt som ekar blockets committade värden
skulle passera en nod som litar på den. Operatörer som kör sin egen
verifierare får självverifiering; standarden vid driftsättning är en enda
slutpunkt. Detta är den ärliga takhöjden för delegerad verifiering: svar är
attribuerbara och arbetet kan oberoende köras om — det är inte trustless.

Sektionsreferenser (spec §N) hänvisar till den interna mainnet-genesis-specen
v0.3 (2026-11-17, inte publicerad); varje refererad semantik är förankrad i
det här förrådet av tester, KAT:er och census-/fingeravtrycksankare.

## 5. Snabbstart: en provnod på en minut

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Bannern meddelar nätverksidentiteten, genesis-ankaret
(`anchor=6eb7f8a6602e234e`) och RPC-lyssnarraden — den sista raden är
liveness-kontrollen. `--selftest --mode solo` kör självtestet vid uppstart
(`anchor OK`) och avslutar. För ett mesh av flera noder startar du en
ordering-nod och låter följare ansluta med `--peer` (se `--gossip` nedan) —
samma uppstartrad som [`vidi-wallet`](https://github.com/vidichain/vidi-wallet)
och [`vidi-sdk`](https://github.com/vidichain/vidi-sdk)-snabbstarterna
använder. Flagg- och miljötabellerna nedan är hela driftytan.

## 6. Att driva noden (vidid-genesis)

Uppstartflaggor (var och en tar ett värde om inget annat anges):

| flagga | betydelse |
|---|---|
| `--mode` | **obligatorisk** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (pruned-ansiktet; snapshot-ikapphämtning uppgraderar archive-/pruned-anslutningar) |
| `--data` | datadir (skapas om den saknas; WAL + liggare bor här) |
| `--rpc` | lyssnaradress för newline-JSON-RPC (standard `127.0.0.1:9211`) |
| `--gossip` | lyssnaradress för gossip; upprepa `--peer <addr>` för att ansluta till befintliga peers |
| `--miner-rpc` | GPU-verifieringstjänstens slutpunkt som noden frågar |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | poolen av verifierarslutpunkter, tillåtna värdar, karta per höjd och kommittéstorleken N (en accept kräver N distinkta slutpunkters signerade PASS-röster; standard 2 — `--verify-committee 1` behåller uttryckligen den äldre seriella vägen, fortfarande med krav på signerad dom) |
| `--selftest` | självtest-ansiktet vid uppstart |
| `--convert-ledger` | konverterings-ansiktet för äldre liggare |
| `--version` / `-V` | skriv ut byggets versionsrad |

Miljövariabler (alla valfria; oansatt = standard):

| variabel | betydelse |
|---|---|
| `TN_TEST_SKIP_GPU` | kör GPU-verifieringsstacken i dess CPU-only-testgate (replikdriller och CI; produktionsnoder sätter aldrig detta) |
| `TN_REPLAY_ENFORCE` | verkställning av replay-bindning — `0` är en **nödlucka som bara rapporterar** (överträdelser loggas, avvisas inte; använd den för att öppna en test-datadir igen mot ett omstartat träd). Oansatt/annat = verkställt: en replayad rad som bryter mot sin bindning avvisar replayen. Uppstartraden meddelar det lösta ansiktet |
| `TN_EXPECT_NETWORK` | förväntat nätverks-id — vägra att starta (fail-closed) om kedjan svarar med ett annat |
| `TN_VERIFY_QUIET_SECS` | lästimeout för verifierarslutpunkter i sekunder (tystfönstret innan en slutpunkt döms död; en total budget per anrop rygger upp den, så att en långsamt droppande slutpunkt inte kan hålla accepten för alltid) |
| `TN_VERIFY_TOTAL_SECS` | total wall-clock-budget för ett verifieringsanrop mot en verifierarslutpunkt (standard `600`) — tystfönstret är ansiktet per läsning inuti den; en långsamt droppande slutpunkt kan inte hålla accepten bortom det totala. Literalen `0` ger varje anrop nollbudget omedelbart (testansiktet) |
| `TN_RPC_MAX_CONNS` | gräns för samtidiga anslutningar till nodens RPC (standard 64; gossip har egna gränser) |
| `TN_RPC_MAX_CONNS_PER_IP` | gräns för nodens RPC per käll-IP (standard 16 — ett hushåll bakom NAT med pågående `hit`-anslutningar plus `tip`-pollningar behöver detta utrymme) |
| `TN_HIT_HEARTBEAT` | när variabeln är satt aktiveras hit-heartbeat-tråden (liveness-raden för verify-recompute) |
| `TN_REAL_LEDGER` | revisionsansiktet: skanna den levande liggaren efter bindningsöverträdelser, enbart rapportering |

Datadirens layout (relativt `--data`):

| fil | innehåll |
|---|---|
| `genesis_ledger.vldg` | den binära liggaren (VLDG-postformat, fsyncad per block) |
| `genesis_ledger.jsonl` | liggarens äldre line-JSON-ansikte (v0.2-era / revisionsverktyg) |
| `wal.jsonl` | write-ahead-logg |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | snapshot-bokföring (chunkade snapshot-delar landar i `snapshot_parts/`) |

RPC:en är samma newline-JSON-protokoll som SDK:n talar — `tip` / `acct` /
`pool` / `submit` / `template` / `status` plus det minerriktade
`hit`-acceptverbet; se [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) för
en klientgenomgång. Det finns ingen `--help`-flagga: ett okänt argument vägras
högljutt med namn (`vidid-genesis: unknown arg …`, exit 2) — flaggtabellen
ovan är den auktoritativa ytan.

## 7. De fail-closed-ansiktena

1. **Beständighetsordningen verkställs, inte hoppas på.** Liggartillägg
   fsyncas innan minnet byts; mempool-WAL:en fsyncas innan poolen muteras;
   indexskrivningen per block fsyncas efter liggaren (data före index). En
   sönderriven sista liggarpost karantäneras bit-exakt till `.vldg.corrupt`
   och kedjan trunkeras till det verifierade prefixet — korruption mitt i
   filen vägrar i stället uppstarten högljutt.
2. **Peers kan inte flytta tillstånd.** Relaygrindar körs innan någon
   tillståndsändring; varje kandidatblock appliceras på en klonad projektion
   och committas först när varje grind passerats; fork-batcher måste vara
   sammanhängande innan indexering; reorg-djupet är takat.
3. **Wire-indata avgränsas innan de tolkas.** Transporten takas först (ram,
   rad, chunk, blockstorlek), antal kontrolleras mot rubriker, okända
   kind/taggar/flaggor fail closed med namngivna fel — spikat uttömmande av
   drillar med fientliga indata och fuzz-korpora.
4. **Röster räknas per signerarnyckel, inte per slutpunkt.** Dubbel PASS från
   en nyckel vid två slutpunkter observeras men räknas aldrig; domer kan inte
   replayas över höjder (höjden ligger i signaturpreimagen).
5. **Ogränsad tillväxt förhindras.** Mempool,
   peer-tabeller, deltagar- och pack-tabeller, snapshot-staging, cacher —
   varje ackumulator takas med deterministisk utkastning.

## 8. Bygga och testa

```sh
cargo test --release
```

Workspacet byggs från en färsk klon — text-KAT:erna är incheckade och inga
modellvikter eller genererade vektorer behövs. De differentiella crates körs
fristående: `cargo test -p f1-diff` och, från sin egen katalog,
`cargo test -p tnet-second-impl`.

Testnet-tokens har inget värde.

## Licens

Apache-2.0 — se [`LICENSE`](LICENSE).

**Om du använder den här koden** låter Apache-2.0 dig använda, ändra och
omdistribuera den — även i closed-source- och kommersiella produkter — utan
att publicera dina egna ändringar. I gengäld: håll attributionen synlig —
leverera [`LICENSE`](LICENSE) tillsammans med koden, behåll
copyright-/SPDX-noteringarna i källfilerna, behåll innehållet i `NOTICE` och
märk upp de filer du ändrat. Du behöver inte kreditera VIDI i din produkts UI
eller marknadsföring; skyldigheten fäster vid den distribuerade koden. Du får
inte använda VIDI:s namn eller logotyp som om din produkt vore officiell.

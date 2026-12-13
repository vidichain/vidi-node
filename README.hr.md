<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <strong>Hrvatski</strong> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> prijevod sinkroniziran sa `README.md` (engleski kanon), stanje 2026-12-12.

# vidi-node — čvor i knjižnica konsenzusa VIDI lanca

Ovaj repozitorij čuva dva programa koja VIDI čine lancem: **`tnet-core`**, knjižnicu koja definira pravila (što je valjan blok, kako se računaju naknade i nagrade, kako se mijenja stanje), i **`vidid-genesis`**, binar čvora koji ta pravila izvodi — primanje blokova, služenje klijentima i delegiranje GPU posla provjere. Pročitana od vrha do dna, ova datoteka opisuje što je lanac i kako pokrenuti svoj.

## 1. Temeljni koncept

VIDI je coin s poštenim lansiranjem čiji je proof-of-work **stvarna int8 inferencija jezičnog modela** (matematika živi u [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); rudar živi u [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Blok tvrdi: „ovaj GPU rad je izveden i dao je točno ove izlaze". Zadatak čvora je odlučiti — za svaku tvrdnju — je li to istina, bez vjere tvrditelju:

1. **Prvo jeftini slojevi.** Struktura, visine, potpisi, rasporedi naknada, ciljevi težine — sve što je provjerivo bez GPU-a provjerava se prije nego što išta skupo počne.
2. **Skupi sloj se preračunava, ne vjeruje mu se.** Inferenciju ponovno izvode neovisne krajnje točke provjeritelja na GPU-u (komitet provjere); blok se prima samo kad dovoljno različitih krajnjih točaka s atribucijom putem potpisa glasuje PASS na istim tokenima i digestima.
3. **Sve zatajuje zatvoreno (fail-closed).** Pogreška parsiranja, istek vremena, promašaj kvoruma, pokidani zapis ledgera — svaka anomalija glasno odbija umjesto nagađanja. Kvorum provjere ispod veličine komiteta znači da blok *nije* primljen, nikad „primljen ionako".

Nagrede određuje protokol, ne mišljenje ovog koda: 70% svakog bloka ide rudaru, 30% stakerima, 0% razvoju — zauvijek. Coinbase je *izveden iz visine bloka*, ne nošen u bloku, pa u bloku nema ničega što bi ga lažni rudar mogao napuhati.

## 2. Kako se rađa blok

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

Svaka strelica koja može zakazati, zakazuje zatvoreno: spor ili mrtva krajnja točka hoda dalje po lancu krajnjih točaka; kvorum koji se nikad ne dovrši ostavlja blok pošteno neosuđenim (rudar pokušava ponovno; ništa nije odbijeno pogrešno).

## 3. Crateovi

| crate | uloga u jednom retku |
|---|---|
| `crates/tnet-core/` | **Pravila.** Format bloka, kanonska serializacija, podjela coinbase-a (70/30), stroj stanja stakinga, prilagodba cilja težine v1/v2, upravljanje, wire kodeki, tekstni KAT-ovi (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **Stroj.** Binar `vidid-genesis`: gossip, binarni ledger (VLDG), RPC, servis GPU-provjere, snapshoti, dokazi stanja |
| `crates/f1-diff/` | **Sjena.** Neovisni ledger diferencijalnih testova (šira sjena presavijanja stanja + globalni identitet očuvanja koji glasno ode u negativno ako vrijednost bude ikad iskovana); samo za testove, nikad se ne linka u čvor |
| `crates/tnet-second-impl/` | **Druga implementacija.** Namjerno naivno ponovno izvođenje presavijanja stanja po računu, sastavljeno zasebno (nije član radnog prostora) i unakrsno usklađivano s `tnet-core` — sjena punog ledgera živi u `f1-diff` |
| `crates/bench-cpu/` | Harness za mjerenje na CPU-u (sintetski podaci, bez lanca, bez mreže) |

`tnet-core` ovisi o `pow2-pcg64` iz susjednog radnog prostora [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — relativna putanja unutar razvojnog monorepa i git ovisnost pribijena tagom u objavljenim samostalnim repozitorijima. Dok samostalni izvoz to ne prebaci, samostalni klon rješava putanju putem checkouta `vidi-kernels` uz ovo spremište (CI radi isto).

## 4. Model povjerenja provjere (pošteni strop)

Inferencija bloka preračunava se krajnjim točkama provjeritelja na GPU-u; prihvaćajući čvor uspoređuje potpisane rezultate krajnjih točaka s tokenima i digestom logits zaključanim u bloku. Prihvaćajući čvor sam ne izvodi model. Sigurnost stoga počiva na barem jednoj ispitanoj krajnjoj točki koja pošteno preračunava; uz `committee>=2` prihvaćanje traži potpisane glasove PASS od N različitih krajnjih točaka. Potpisi krajnjih točaka vežu *tko* je odgovorio, ne to da je odgovor preračunan — zlonamjerna krajnja točka koja ekom vraća zaključane vrijednosti bloka proći će kod čvora koji joj vjeruje. Operateri koji vode vlastitog provjeritelja dobivaju samoprovjeru; deploy-time zadano je jedna krajnja točka. To je pošteni strop delegirane provjere: odgovori su atributivni, a rad je neovisno ponovno izvediv — nije trustless.

Reference na odjeljke (spec §N) citiraju internu specifikaciju genesis mainneta v0.3 (2026-11-17, neobjavljena); svaka spomenuta semantika pribijena je u ovom repozitoriju testovima, KAT-ovima i sidrima popisa/otiska.

## 5. Brzi početak: čvor za probu u jednoj minuti

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Banner najavljuje identitet mreže, sidro genesis (`anchor=7b222f342bdc5cef`) i redak slušanja RPC — taj zadnji redak je provjera živosti. `--selftest --mode solo` izvodi samotest pri pokretanju (`anchor OK`) i izlazi. Za mesh više čvorova podignite čvor za ordering i pridružite mu sljednike putem `--peer` (vidi `--gossip` dolje) — isti redak pokretanja koji koriste quickstarti [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) i [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Tablice zastavica i varijabli okoline dolje su potpuna radna površina.

## 6. Upravljanje čvorom (vidid-genesis)

Zastavice pokretanja (svaka prima vrijednost ako nije naznačeno drugačije):

| zastavica | značenje |
|---|---|
| `--mode` | **obvezna** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (način pruned; dohanje snapshotom unaprjeđuje pridruživanja archive/pruned) |
| `--data` | datadir (stvara se ako nedostaje; WAL + ledger žive ovdje) |
| `--rpc` | adresa slušanja RPC newline-JSON (zadano `127.0.0.1:9211`) |
| `--gossip` | adresa slušanja gossip; ponavljajte `--peer <addr>` da se pridružite postojećim peerovima |
| `--miner-rpc` | krajnja točka servisa GPU-provjere koju čvor ispituje |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | skup krajnjih točaka provjeritelja, dopušteni domaćini, mapa po visini i veličina komiteta N (prihvaćanje traži potpisane glasove PASS od N različitih krajnjih točaka; zadano 2 — `--verify-committee 1` izričito zadržava legacy serijski put, i dalje tražeći potpisanu presudu) |
| `--selftest` | način samotesta pri pokretanju |
| `--convert-ledger` | način pretvorbe legacy ledgera |
| `--version` / `-V` | ispiši redak verzije builda |

Varijable okoline (sve neobavezne; nezadane = zadane vrijednosti):

| varijabla | značenje |
|---|---|
| `TN_TEST_SKIP_GPU` | vodi stog GPU-provjere u njegovu testni prolaz samo na CPU-u (vježbe replika i CI; produkcijski čvorovi to nikad ne postavljaju) |
| `TN_REPLAY_ENFORCE` | provođenje vezanja replaya — `0` je **izlaz u nuždi samo-izvještaj** (povrede se zapisuju u dnevnik, ne odbijaju; koristite za ponovno otvaranje testnog datadira na ponovno pokrenutom stablu). Nezadano/drugo = provodi se: replirani redak koji povrijedi svoje vezanje odbija replay. Redak pokretanja najavljuje razriješeni način |
| `TN_EXPECT_NETWORK` | očekivani id mreže — odbij pokretanje (fail-closed) ako lanac odgovori drugačijim |
| `TN_VERIFY_QUIET_SECS` | istek vremena čitanja krajnje točke provjeritelja u sekundama (tiho razdoblje prije nego što se krajnja točka proglasi mrtvom; u potporu mu je ukupni proračun po pozivu, pa sporo-kapljajuća krajnja točka ne može vječno držati prihvaćanje) |
| `TN_VERIFY_TOTAL_SECS` | ukupni proračun stvarnog vremena za jedan poziv provjere krajnje točke provjeritelja (zadano `600`) — tiho razdoblje je njegov unutarnji način po-čitanja; sporo-kapljajuća krajnja točka ne može držati prihvaćanje iznad ukupnoga. Literaal `0` odmah daje nulti proračun svakom pozivu (testni način) |
| `TN_RPC_MAX_CONNS` | ograničenje istovremenih veza RPC-a čvora (zadano 64; gossip ima vlastita ograničenja) |
| `TN_RPC_MAX_CONNS_PER_IP` | ograničenje RPC-a čvora po izvornom IP-u (zadano 16 — kućanstvo iza NAT-a s vezama `hit` u tijeku uz upite `tip` treba tu rezervu) |
| `TN_HIT_HEARTBEAT` | prisutnost uključuje nit hit-heartbeat (redak živosti verify-recompute) |
| `TN_REAL_LEDGER` | revizorski način: pregledaj živi ledger na povrede vezanja, samo-izvještaj |

Raspored datadira (relativno na `--data`):

| datoteka | sadržaj |
|---|---|
| `genesis_ledger.vldg` | binarni ledger (format zapisa VLDG, fsync po bloku) |
| `genesis_ledger.jsonl` | ledger u legacy line-JSON obliku (era v0.2 / alati revizije) |
| `wal.jsonl` | zapisnik write-ahead (WAL) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | knjigovodstvo snapshotova (komadi snapshotova u `snapshot_parts/`) |

RPC je isti newline-JSON protokol kojim govori SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` uz primajuću glagol `hit` za rudare; obilazak klijenta — u [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Nema zastavice `--help`: nepoznati argument glasno se odbija s imenom (`vidid-genesis: unknown arg …`, exit 2) — tablica zastavica gore je autoritativna površina.

## 7. Osobine koje zatajuju zatvoreno

1. **Redoslijed trajnosti se provodi, ne nada mu se.** Dopis u ledger radi fsync prije bilo koje zamjene u memoriji; WAL mempoola radi fsync prije mutacije skupa; zapis indeksa po bloku radi fsync nakon ledgera (podaci prije indeksa). Pokidani posljednji zapis ledgera karantinira se bajt-po-bajt u `.vldg.corrupt` i lanac se odreže do ovjerenog prefiksa — oštećenje usred datoteke umjesto toga glasno odbija pokretanje.
2. **Peerovi ne mogu micati stanje.** Kapije prosljeđivanja rade prije bilo koje promjene stanja; svaki kandidatski blok primjenjuje se na kloniranu projekciju i predaje se tek nakon što sve kapije prođu; fork paketi moraju biti neprekidni prije indeksiranja; dubina reorga je ograničena.
3. **Wire ulazi se ograničavaju prije nego što se raščlane.** Prvo granice transporta (veličine okvira, retka, komada, bloka), brojači se provjeravaju protiv zaglavlja, nepoznati kind/tag/flag zatajuju zatvoreno s imenovanim pogreškama — iscrpno pribijeno vježbama s neprijateljskim unosom i fuzz korpusima.
4. **Glasovi se računaju po ključu potpisnika, ne po krajnjoj točki.** Udvostručen PASS od jednog ključa na dvjema krajnjim točkama opažen je, ali nikad nije izbrojan; presude se ne mogu replirati preko visina (visina je unutar preimage potpisa).
5. **Neograničen rast je spriječen.** Mempool, tablice peerova, tablice sudjelovanja i paketa, staging snapshotova, predmemorije — svaki akumulator je ograničen determinističkim izbacivanjem.

## 8. Gradnja i testovi

```sh
cargo test --release
```

Radni prostor se gradi iz svježeg klona — tekstni KAT-ovi su predani i potrebni niti težine modela ni generirani vektori. Diferencijalni crateovi rade samostalno: `cargo test -p f1-diff` i, iz njegova vlastitog direktorija, `cargo test -p tnet-second-impl`.

Tokeni testneta nemaju vrijednost.

## Licenca

Apache-2.0 — vidi [`LICENSE`](LICENSE).

**Ako koristite ovaj kôd**, Apache-2.0 dopušta korištenje, izmjenu i prerozdjeljivanje — uključujući u zatvorenom kodu i komercijalnim proizvodima — bez objave vlastitih izmjena. Uzvrat: držite pripis vidljivim: isporučite [`LICENSE`](LICENSE) uz kôd, držite copyright/SPDX obavijesti u izvornim datotekama, držite sadržaj `NOTICE`-a i označite datoteke koje ste mijenjali. Ne morate navoditi VIDI u sučelju ili marketingu svog proizvoda; obveza veže se na distribuirani kôd. Ne smijete rabiti ime ili logo VIDI-a kao da je vaš proizvod službeni.

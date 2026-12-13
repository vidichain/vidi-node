<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <strong>Română</strong> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> traducerea este sincronizată cu `README.md` (canonul englez), stare la 2026-12-12.

# vidi-node — nodul și biblioteca de consens ale lanțului VIDI

Acest depozit păstrează cele două programe care fac din VIDI un lanț: **`tnet-core`**, biblioteca care definește regulile (ce este un bloc valid, cum se calculează comisioanele și recompensele, cum se schimbă starea), și **`vidid-genesis`**, binarul nodului care rulează acele reguli — acceptă blocuri, deservește clienți și delegă munca GPU a verificării. Citit de sus în jos, acest fișier descrie ce este lanțul și cum se rulează unul.

## 1. Conceptul de bază

VIDI este o monedă cu lansare corectă al cărei proof-of-work este **inferență int8 reală a unui model lingvistic** (matematica trăiește în [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); minerul trăiește în [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Un bloc afirmă: „munca GPU aceasta a fost făcută și a produs exact aceste ieșiri". Munca nodului este să decidă — pentru fiecare afirmație — dacă este adevărată, fără a avea încredere în cel care afirmă:

1. **Mai întâi straturile ieftine.** Structura, înălțimile, semnăturile, grilele de comisioane, țintele de dificultate — tot ce poate fi verificat fără un GPU este verificat înainte să înceapă orice scump.
2. **Stratul scump este re-calculat, nu crezut.** Inferența este rulată din nou de endpoint-uri verificatoare independente pe GPU (comitetul de verificare); un bloc este acceptat doar când destule endpoint-uri distincte, cu atribuire prin semnătură, votează PASS pe aceiași tokeni și digeste.
3. **Totul este fail-closed.** O eroare de parsare, un timeout, o ratare a cvorumului, o înregistrare sfâșiată a registrului — fiecare anomalie refuză zgomotos în loc să ghicească. Cvorumul de verificare sub dimensiunea comitetului înseamnă că blocul *nu* este acceptat, niciodată „acceptat oricum".

Recompensele sunt fixate de protocol, nu de opinia acestui cod: 70% din fiecare bloc merge către miner, 30% către stakeri, 0% către dezvoltatori — pentru totdeauna. Coinbase-ul este *derivat din înălțimea blocului*, nu transportat în bloc, deci nu există nimic într-un bloc pe care un miner mincinos să-l poată umfla.

## 2. Cum se naște un bloc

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

Fiecare săgeată care poate eșua eșuează închis: un endpoint lent sau mort se plimbă mai departe pe lanțul de endpoint-uri; un cvorum care nu se finalizează niciodată lasă blocul onest nejudecat (minerul reîncearcă; nimic nu este respins din greșeală).

## 3. Crate-urile

| crate | rolul într-o singură linie |
|---|---|
| `crates/tnet-core/` | **Regulile.** Formatul blocului, serializarea canonică, împărțirea coinbase (70/30), mașina de stări a stakingului, retarget de dificultate v1/v2, guvernanța, codecurile wire, KAT-urile text (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **Mașina.** Binarul `vidid-genesis`: gossip, registrul binar (VLDG), RPC, serviciul de verificare GPU, snapshot-urile, dovezile de stare |
| `crates/f1-diff/` | **Umbra.** Un registru independent de testare diferențială (o umbră mai largă a fold-urilor stării + o identitate globală de conservare care merge zgomotos în negativ dacă valoare este vreodată bătută); doar pentru teste, nu este niciodată legat în nod |
| `crates/tnet-second-impl/` | **A doua implementare.** O re-derivare intenționat de naive per-cont a fold-urilor stării, construită standalone (nu este membru al workspace-ului) și verificată încrucișat contra `tnet-core` prin testare diferențială — umbra registrului complet trăiește în `f1-diff` |
| `crates/bench-cpu/` | Harness de măsurare CPU (date sintetice, fără lanț, fără rețea) |

`tnet-core` depinde de `pow2-pcg64` din workspace-ul vecin [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — o cale relativă în interiorul monorepo-ului de dezvoltare, o dependență git fixată prin tag în depozitele standalone publicate. Până când exportul standalone comută acest lucru, un clon standalone rezolvă calea prin intermediul unui checkout `vidi-kernels` lângă acest depozit (CI face la fel).

## 4. Modelul de încredere al verificării (tavanul onest)

Inferența unui bloc este re-calculată de endpoint-uri verificatoare pe GPU; nodul acceptant compară rezultatele semnate ale endpoint-urilor cu tokenii și digestul de logits comis în bloc. Nodul acceptant însuși nu rulează modelul. Siguranța se sprijină deci pe cel puțin un endpoint interogat care re-calculează onest; cu `committee>=2`, acceptarea cere voturi PASS semnate de N endpoint-uri distincte. Semnăturile endpoint-urilor leagă *cine* a răspuns, nu că răspunsul a fost re-calculat — un endpoint rău-intenționat care ecouează valorile comise ale blocului ar trece de un nod care are încredere în el. Operatorii care își rulează propriul verificator primesc auto-verificare; valoarea implicită la deploy este un singur endpoint. Acesta este tavanul onest al verificării delegate: răspunsurile sunt atribuibile, iar munca poate fi rulată din nou independent — nu este trustless.

Referințele la secțiuni (specificația §N) citează specificația internă de genesis mainnet v0.3 (2026-11-17, nepublicată); fiecare semantică referențiată este fixată în acest depozit prin teste, KAT-uri și ancorele de recensământ/amprentă.

## 5. Start rapid: un nod de încercare într-un minut

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Bannerul anunță identitatea rețelei, ancora genesis (`anchor=7b222f342bdc5cef`) și linia de ascultare RPC — ultima linie este verificarea de viață. `--selftest --mode solo` rulează auto-testul de pornire (`anchor OK`) și iese. Pentru un mesh multi-nod, porniți un nod de ordering și alăturați-i urmăritori cu `--peer` (vezi `--gossip` mai jos) — aceeași linie de pornire pe care o folosesc quickstart-urile [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) și [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Tabelele de flag-uri și variabile de mediu de mai jos sunt întreaga suprafață de operare.

## 6. Operarea nodului (vidid-genesis)

Flag-uri de pornire (fiecare ia o valoare dacă nu se notează altfel):

| flag | înțeles |
|---|---|
| `--mode` | **obligatoriu** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (fața pruned; ajunsul din urmă prin snapshot îmbunătățește alăturările archive/pruned) |
| `--data` | datadir (creat dacă lipsește; WAL + registrul trăiesc aici) |
| `--rpc` | adresa de ascultare RPC newline-JSON (implicit `127.0.0.1:9211`) |
| `--gossip` | adresa de ascultare gossip; repetați `--peer <addr>` pentru a vă alătura peer-urilor existente |
| `--miner-rpc` | endpoint-ul serviciului de verificare GPU pe care nodul îl interoghează |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool-ul de endpoint-uri verificatoare, gazdele permise, mapa per-înălțime și dimensiunea comitetului N (o acceptare cere voturi PASS semnate de N endpoint-uri distincte; implicit 2 — `--verify-committee 1` păstrează explicit calea serială legacy, cerând în continuare un verdict semnat) |
| `--selftest` | fața de auto-test la pornire |
| `--convert-ledger` | fața de conversie a registrului legacy |
| `--version` / `-V` | tipărește linia de versiune a build-ului |

Variabile de mediu (toate opționale; nesetate = implicite):

| variabilă | înțeles |
|---|---|
| `TN_TEST_SKIP_GPU` | rulează stack-ul de verificare GPU în poarta sa de test doar-CPU (exerciții pe replici și CI; nodurile de producție nu setează niciodată asta) |
| `TN_REPLAY_ENFORCE` | aplicarea legării de replay — `0` este o **supapă de scăpare doar-raport** (încălcările sunt jurnalizate, nu respinse; folosiți-o pentru a redeschide un datadir de test pe un arbore repornit). Nesetat/altceva = aplicat: un rând re-rulat care își încalcă legarea respinge replay-ul. Linia de pornire anunță fața rezolvată |
| `TN_EXPECT_NETWORK` | id-ul de rețea așteptat — refuză pornirea (fail-closed) dacă lanțul răspunde cu unul diferit |
| `TN_VERIFY_QUIET_SECS` | timeout-ul de citire al endpoint-ului verificator în secunde (fereastra liniștită înainte ca un endpoint să fie judecat mort; un buget total per-apel îl susține, astfel încât un endpoint cu picurare lentă nu poate ține acceptarea pentru totdeauna) |
| `TN_VERIFY_TOTAL_SECS` | bugetul total de timp real pentru un apel de verificare al endpoint-ului verificator (implicit `600`) — fereastra liniștită este fața per-citire din interiorul său; un endpoint cu picurare lentă nu poate ține acceptarea peste total. Literalul `0` stabilește imediat buget zero fiecărui apel (fața de test) |
| `TN_RPC_MAX_CONNS` | limita conexiunilor RPC simultane ale nodului (implicit 64; gossip are propriile limite) |
| `TN_RPC_MAX_CONNS_PER_IP` | limita RPC a nodului per-IP-sursă (implicit 16 — o gospodărie în spatele unui NAT cu conexiuni `hit` în curs plus interogări `tip` are nevoie de acest spațiu suplimentar) |
| `TN_HIT_HEARTBEAT` | prezența activează firul hit-heartbeat (linia de viețuire verify-recompute) |
| `TN_REAL_LEDGER` | fața de audit: scanează registrul viu pentru încălcări de legare, doar-raport |

Aranjamentul datadirului (relativ la `--data`):

| fișier | conținut |
|---|---|
| `genesis_ledger.vldg` | registrul binar (formatul de înregistrări VLDG, fsync per bloc) |
| `genesis_ledger.jsonl` | fața legacy line-JSON a registrului (era v0.2 / unelte de audit) |
| `wal.jsonl` | jurnal write-ahead (WAL) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | contabilitatea snapshot-urilor (bucățile de snapshot aterizează în `snapshot_parts/`) |

RPC este același protocol newline-JSON pe care îl vorbește SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus verbul de acceptare `hit` orientat spre miner; un tur al clientului — în [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Nu există flag `--help`: un argument necunoscut este refuzat zgomotos pe nume (`vidid-genesis: unknown arg …`, exit 2) — tabelul de flag-uri de mai sus este suprafața autoritativă.

## 7. Fețele fail-closed

1. **Ordinea durabilității este aplicată, nu sperată.** Adăugarea în registru face fsync înainte de orice înlocuire în memorie; WAL-ul mempoolului face fsync înainte de mutarea pool-ului; scrierea indexului per bloc face fsync după registru (datele înaintea indexului). O înregistrare finală sfâșiată a registrului este carantinată octet cu octet în `.vldg.corrupt` și lanțul se trunchiază la prefixul verificat — corupția la mijlocul fișierului refuză în schimb pornirea zgomotos.
2. **Peer-ii nu pot muta starea.** Porțile de relay rulează înaintea oricărei schimbări de stare; fiecare bloc candidat este aplicat pe o proiecție clonată și comis doar după ce fiecare poartă trece; loturile fork trebuie să fie contigue înainte de indexare; adâncimea reorg este plafonată.
3. **Intrările de wire sunt mărginite înainte de a fi parsate.** Mai întâi plafoanele transportului (dimensiunile cadru, linie, bucată, bloc), contorurile sunt verificate contra antetelor, tipurile/tag-urile/flag-urile necunoscute eșuează închis cu erori numite — fixate exhaustiv de exerciții cu intrări ostile și corpora fuzz.
4. **Voturile sunt numărate după cheia semnatarului, nu după endpoint.** Un PASS duplicat de la aceeași cheie la două endpoint-uri este observat dar niciodată numărat; verdicturile nu pot fi re-rulate între înălțimi (înălțimea este în interiorul preimage-ului semnăturii).
5. **Creșterea ne mărginită este prevenită.** Mempool-ul, tabelele de peer-i, tabelele de participare și de pachete, staging-ul snapshot-urilor, cache-urile — fiecare acumulator este plafonat cu eliminare deterministă.

## 8. Construire și testare

```sh
cargo test --release
```

Workspace-ul se construiește dintr-un clon proaspăt — KAT-urile text sunt comise și nu sunt necesare greutăți de model sau vectori generați. Crate-urile diferențiale rulează standalone: `cargo test -p f1-diff` și, din propriul său director, `cargo test -p tnet-second-impl`.

Tokenii testnetului nu au valoare.

## Licență

Apache-2.0 — a se vedea [`LICENSE`](LICENSE).

**Dacă folosiți acest cod**, Apache-2.0 vă lasă să îl folosiți, modificați și redistribuiți — inclusiv în produse closed-source și comerciale — fără a publica propriile modificări. În schimb, păstrați atribuirea vizibilă: livrați [`LICENSE`](LICENSE) alături de cod, păstrați notificările copyright/SPDX în fișierele sursă, păstrați conținutul `NOTICE` și marcați fișierele pe care le-ați schimbat. Nu trebuie să creditați VIDI în UI-ul sau marketingul produsului dvs.; obligația se atașează codului distribuit. Nu puteți folosi numele sau logo-ul VIDI ca și cum produsul dvs. ar fi oficial.

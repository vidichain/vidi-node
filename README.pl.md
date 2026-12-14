<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <strong>Polski</strong> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> tłumaczenie zsynchronizowane z `README.md` (kanon angielski), stan na 2026-12-12.

# vidi-node — node i biblioteka konsensusu łańcucha VIDI

To repozytorium trzyma dwa programy, które czynią VIDI łańcuchem: **`tnet-core`** — bibliotekę definiującą zasady (co jest ważnym blokiem, jak liczą się opłaty i nagrody, jak zmienia się stan), oraz **`vidid-genesis`** — binarkę node'a, która te zasady wykonuje — przyjmuje bloki, obsługuje klientów i deleguje pracę GPU weryfikacji. Przeczytany od góry do dołu, plik ten opisuje, czym jest łańcuch i jak uruchomić własny.

## 1. Podstawowa koncepcja

VIDI to moneta z uczciwym uruchomieniem, której proof-of-work jest **prawdziwą inferencją int8 modelu językowego** (matematyka mieszka w [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); miner mieszka w [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Blok twierdzi: „ta praca GPU została wykonana i wyprodukowała dokładnie te wyjścia". Zadaniem node'a jest rozstrzygnięcie — dla każdego twierdzenia — czy to prawda, bez zaufania twierdzącemu:

1. **Najpierw tanie warstwy.** Struktura, wysokości, podpisy, harmonogramy opłat, difficulty targets — wszystko, co da się sprawdzić bez GPU, jest sprawdzane, zanim zacznie się cokolwiek drogiego.
2. **Warstwa droga nie jest ufana, lecz przeliczana od nowa.** Inferencję ponownie wykonują niezależne endpointy-weryfikatory na GPU (komitet weryfikacji); blok jest przyjmowany tylko wtedy, gdy wystarczająco wielu różnych endpointów z podpisową atrybucją zagłosuje PASS na tych samych tokenach i digestach.
3. **Wszystko jest fail-closed.** Błąd parsowania, timeout, niewyłapanie kworum, rozerwany wpis ledgera — każda anomalia głośno odmawia, zamiast zgadywać. Kworum weryfikacji poniżej rozmiaru komitetu oznacza, że blok *nie* jest przyjmowany, nigdy „przyjęty mimo wszystko".

Nagrody są ustalone przez protokół, nie przez opinię tego kodu: 70% każdego bloku trafia do minera, 30% do stakerów, 0% do deweloperów — na zawsze. Coinbase jest *wyprowadzany z wysokości bloku*, nie przenoszony w bloku, więc nie ma w bloku niczego, co kłamiący miner mógłby zawyżyć.

## 2. Jak rodzi się blok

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

Każda strzałka, która może zawieść, zawodzi na zamknięto: wolny lub martwy endpoint przechodzi po łańcuchu endpointów dalej; kworum, które się nigdy nie dopełnia, pozostawia blok uczciwie nieosądzony (miner ponawia próbę; nic nie jest odrzucane omyłkowo).

## 3. Crate'y

| crate | rola w jednym wierszu |
|---|---|
| `crates/tnet-core/` | **Zasady.** Format bloku, kanoniczna serializacja, podział coinbase (70/30), maszyna stanów stakingu, retarget trudności v1/v2, governance, kodeki wire, tekstowe KAT-i (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **Maszyna.** Binarka `vidid-genesis`: gossip, binarny ledger (VLDG), RPC, serwis weryfikacji GPU, snapshoty, dowody stanu |
| `crates/f1-diff/` | **Cień.** Niezależny ledger testów różnicowych (szerszy cień foldów stanu + globalna tożsamość zachowania, która głośno schodzi na minus, gdyby wartość kiedykolwiek została wybita); tylko do testów, nigdy nie linkowany do node'a |
| `crates/tnet-second-impl/` | **Druga implementacja.** Celowo naiwne per-konto ponowne wyprowadzenie foldów stanu, zbudowane standalone (nie jest członkiem workspace) i sprawdzane krzyżowo z `tnet-core` — cień pełnego ledgera mieszka w `f1-diff` |
| `crates/bench-cpu/` | Harness pomiarowy CPU (dane syntetyczne, bez łańcucha, bez sieci) |

`tnet-core` zależy od `pow2-pcg64` z sąsiedniego workspace'u [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — ścieżka względna wewnątrz monorepo deweloperskiego, zależność git przypięta tagiem w opublikowanych samodzielnych repozytoriach. Dopóki samodzielny eksport tego nie przełączy, samodzielny klon rozwiązuje ścieżkę przez checkout `vidi-kernels` obok tego repozytorium (CI robi to samo).

## 4. Model zaufania weryfikacji (uczciwy sufit)

Inferencja bloku jest przeliczana od nowa przez endpointy-weryfikatory na GPU; przyjmujący node porównuje podpisane wyniki endpointów z zacommitowanymi w bloku tokenami i digestem logitów. Przyjmujący node sam nie wykonuje modelu. Bezpieczeństwo opiera się więc na co najmniej jednym odpytanym endpointzie, który uczciwie przelicza; przy `committee>=2` przyjęcie wymaga podpisanych głosów PASS od N różnych endpointów. Podpisy endpointów wiążą *kto* odpowiedział, nie to, że odpowiedź została przeliczona — złośliwy endpoint, który echem zwraca zacommitowane wartości bloku, przejdzie u node'a, który mu ufa. Operatorzy prowadzący własny weryfikator dostają samoweryfikację; domyślna wartość deploy-time to jeden endpoint. To uczciwy sufit delegowanej weryfikacji: odpowiedzi są atrybuowalne, a praca jest niezależnie ponownie wykonywalna — nie jest trustless.

Odwołania do sekcji (spec §N) cytują wewnętrzną specyfikację genesis mainnetu v0.3 (2026-11-17, niepublikowana); każda przywołana semantyka jest przypięta w tym repozytorium testami, KAT-ami i kotwicami spisu/odcisku.

## 5. Szybki start: node na próbę w jedną minutę

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Baner ogłasza tożsamość sieci, kotwicę genesis (`anchor=6eb7f8a6602e234e`) i wiersz nasłuchu RPC — ten ostatni wiersz jest sprawdzeniem żywotności. `--selftest --mode solo` wykonuje autotest czasu bootu (`anchor OK`) i kończy. Dla mesha z wielu node'ów podnieś node'a typu ordering i dołącz do niego followerów przez `--peer` (zob. `--gossip` niżej) — ten sam wiersz bootu, którego używają quickstarty [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) i [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Tabele flag i zmiennych środowiskowych poniżej to pełna powierzchnia operacyjna.

## 6. Obsługa node'a (vidid-genesis)

Flagi bootu (każda przyjmuje wartość, jeśli nie zaznaczono inaczej):

| flaga | znaczenie |
|---|---|
| `--mode` | **obowiązkowa** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (wariant pruned; dogonienie snapshotem ulepsza dołączanie archive/pruned) |
| `--data` | datadir (tworzony, gdy go brak; WAL + ledger mieszkają tutaj) |
| `--rpc` | adres nasłuchu RPC newline-JSON (domyślnie `127.0.0.1:9211`) |
| `--gossip` | adres nasłuchu gossip; powtarzaj `--peer <addr>`, by dołączać do istniejących peerów |
| `--miner-rpc` | endpoint serwisu weryfikacji GPU, odpytywany przez node'a |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pula endpointów weryfikatorów, dozwolone hosty, mapa per-wysokość i rozmiar komitetu N (przyjęcie wymaga podpisanych głosów PASS od N różnych endpointów; domyślnie 2 — `--verify-committee 1` wprost zachowuje legacy ścieżkę szeregową, nadal wymagając podpisanego werdyktu) |
| `--selftest` | wariant autotestu czasu bootu |
| `--convert-ledger` | wariant konwersji legacy ledgera |
| `--version` / `-V` | wypisz wiersz wersji builda |

Zmienne środowiskowe (wszystkie opcjonalne; nieustawione = domyślne):

| zmienna | znaczenie |
|---|---|
| `TN_TEST_SKIP_GPU` | uruchamiaj stos weryfikacji GPU w jego bramce testu wyłącznie na CPU (ćwiczenia na replikach i CI; node'y produkcyjne nigdy tego nie ustawiają) |
| `TN_REPLAY_ENFORCE` | wymuszanie wiązania replaya — `0` to **wyjście awaryjne tylko-raport** (naruszenia są logowane, nie odrzucane; użyj, by otworzyć ponownie testowy datadir na restarcie drzewa). Nieustawione/inne = wymuszane: powtórzony wiersz, który narusza swoje wiązanie, odrzuca replay. Wiersz bootu ogłasza rozstrzygnięty wariant |
| `TN_EXPECT_NETWORK` | oczekiwane id sieci — odmowa startu (fail-closed), jeśli łańcuch odpowie innym |
| `TN_VERIFY_QUIET_SECS` | timeout odczytu endpointu weryfikatora w sekundach (ciche okno, zanim endpoint zostanie uznany za martwy; wspiera je całkowity budżet na wywołanie, więc endpoint kapiący powoli nie może trzymać przyjęcia w nieskończoność) |
| `TN_VERIFY_TOTAL_SECS` | całkowity budżet czasu zegara ściennego na jedno wywołanie weryfikacji endpointu weryfikatora (domyślnie `600`) — ciche okno to zawarty w nim wariant na-odczyt; endpoint kapiący powoli nie może trzymać przyjęcia ponad limit całkowity. Literał `0` natychmiast zeruje budżet każdego wywołania (wariant testowy) |
| `TN_RPC_MAX_CONNS` | limit równoczesnych połączeń RPC node'a (domyślnie 64; gossip ma własne limity) |
| `TN_RPC_MAX_CONNS_PER_IP` | limit RPC node'a na IP źródłowe (domyślnie 16 — gospodarstwo domowe za NAT-em z trwającymi połączeniami `hit` plus odpytaniami `tip` potrzebuje tego zapasu) |
| `TN_HIT_HEARTBEAT` | obecność włącza wątek hit-heartbeat (wiersz żywotności verify-recompute) |
| `TN_REAL_LEDGER` | wariant audytu: skanuj żywy ledger pod kątem naruszeń wiązań, tylko-raport |

Układ datadir (względem `--data`):

| plik | zawartość |
|---|---|
| `genesis_ledger.vldg` | binarny ledger (format rekordów VLDG, fsync per blok) |
| `genesis_ledger.jsonl` | wariant ledgera line-JSON (era v0.2 / narzędzia audytowe) |
| `wal.jsonl` | dziennik write-ahead (WAL) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | księgowość snapshotów (kawałki snapshotu lądują w `snapshot_parts/`) |

RPC to ten sam protokół newline-JSON, którym mówi SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus przyjmujący czasownik `hit` dla minerów; przejście po stronie klienta — w [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Nie ma flagi `--help`: nieznany argument jest głośno odrzucany z nazwą (`vidid-genesis: unknown arg …`, exit 2) — tabela flag powyżej jest autorytatywną powierzchnią.

## 7. Gwarancje fail-closed

1. **Kolejność trwałości jest wymuszana, nie na nią się liczy.** Dopisanie do ledgera robi fsync przed jakąkolwiek podmianą w pamięci; WAL mempoola robi fsync przed mutacją puli; zapis indeksu per blok robi fsync po ledgerze (dane przed indeksem). Rozerwany ostatni wpis ledgera jest kwarantannowany bajt po bajcie do `.vldg.corrupt`, a łańcuch ucina się do zweryfikowanego prefiksu — uszkodzenie w środku pliku zamiast tego głośno odrzuca boot.
2. **Peery nie mogą poruszać stanem.** Bramki relaya działają przed jakąkolwiek zmianą stanu; każdy kandydacki blok jest aplikowany do sklonowanej projekcji i commitowany dopiero po przejściu wszystkich bramek; paczki forka muszą być ciągłe przed indeksacją; głębokość reorga jest ograniczona.
3. **Wejścia z wire są ograniczane, zanim zostaną sparsowane.** Najpierw limity transportu (rozmiary ramki, wiersza, kawałka, bloku), liczniki są sprawdzane względem nagłówków, nieznane kind/tag/flag zawodzą na zamknięto z nazwanymi błędami — wyczerpująco przypięte ćwiczeniami z wrogim wejściem i korpusami fuzz.
4. **Głosy są liczone według klucza podpisującego, nie endpointu.** Zdublowany PASS z jednego klucza na dwóch endpointach jest obserwowany, lecz nigdy liczony; werdykty nie mogą się odtwarzać między wysokościami (wysokość jest wewnątrz preimage podpisu).
5. **Nieograniczony wzrost jest wykluczony.** Mempool, tabele peerów, tabele uczestnictwa i paczek, staging snapshotów, cache — każdy akumulator jest ograniczony z deterministycznym usuwaniem.

## 8. Budowa i testy

```sh
cargo test --release
```

Workspace buduje się ze świeżego klona — tekstowe KAT-i są commitowane i żadne wagi modelu ani wygenerowane wektory nie są potrzebne. Crate'y różnicowe działają standalone: `cargo test -p f1-diff` oraz, z jego własnego katalogu, `cargo test -p tnet-second-impl`.

Tokeny testnetu nie mają wartości.

## Licencja

Apache-2.0 — zob. [`LICENSE`](LICENSE).

**Jeśli używasz tego kodu**, Apache-2.0 pozwala ci go używać, modyfikować i redystrybuować — także w produktach zamkniętych i komercyjnych — bez publikowania własnych zmian. W zamian utrzymuj widoczną atrybucję: dostarczaj [`LICENSE`](LICENSE) razem z kodem, zachowuj noty copyright/SPDX w plikach źródłowych, zachowuj zawartość `NOTICE` i oznaczaj zmienione przez siebie pliki. Nie musisz wymieniać VIDI w UI ani marketingu twojego produktu; zobowiązanie dotyczy dystrybuowanego kodu. Nie możesz używać nazwy ani logo VIDI tak, jakby twój produkt był oficjalnym.

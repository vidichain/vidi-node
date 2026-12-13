<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <strong>Deutsch</strong> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Übersetzung synchronisiert mit `README.md` (englischer Kanon), Stand 2026-12-12.

# vidi-node — die Node- und Konsensbibliothek der VIDI-Blockchain

Dieses Repository enthält die beiden Programme, die aus VIDI eine Chain machen: **`tnet-core`**, die Bibliothek, die die Regeln definiert (was ein gültiger Block ist, wie Gebühren und Belohnungen berechnet werden, wie sich der State ändert), und **`vidid-genesis`**, die Node-Binary, die diese Regeln ausführt — sie nimmt Blöcke an, bedient Clients und delegiert die GPU-Arbeit der Verifikation. Von oben nach unten gelesen, beschreibt diese Datei, was die Chain ist und wie man eine betreibt.

## 1. Kernkonzept

VIDI ist eine Fair-Launch-Coin, deren Proof-of-Work **echte int8-Sprachmodell-Inferenz** ist (die Mathematik lebt in [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); der Miner lebt in [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Ein Block behauptet „diese GPU-Arbeit wurde geleistet und hat genau diese Ausgaben produziert“. Die Aufgabe des Nodes ist es, für jede Behauptung zu entscheiden — ohne dem Behauptenden zu vertrauen:

1. **Billige Layer zuerst.** Struktur, Höhen, Signaturen, Gebührenpläne, Schwierigkeitsziele — alles, was sich ohne GPU prüfen lässt, wird geprüft, bevor irgendetwas Teures passiert.
2. **Die teure Layer wird neu berechnet, nicht geglaubt.** Die Inferenz wird von unabhängigen GPU-Verifier-Endpunkten neu ausgeführt (das Verify-Committee); ein Block wird nur akzeptiert, wenn genug unterschiedliche, per Signatur attribuierte Endpunkte über dieselben Tokens und Digests mit PASS abstimmen.
3. **Alles ist fail-closed.** Ein Parse-Fehler, ein Timeout, ein verfehltes Quorum, ein zerrissener Ledger-Eintrag — jede Anomalie verweigert laut statt zu raten. Liegt das Verifikationsquorum unter der Committee-Größe, wird ein Block *nicht* akzeptiert, niemals „trotzdem akzeptiert“.

Die Rewards legt das Protokoll fest, nicht die Meinung dieses Codes: 70% jedes Blocks gehen an den Miner, 30% an Staker, 0% an Entwickler — für immer. Die Coinbase wird *aus der Blockhöhe abgeleitet*, nicht im Block mitgeführt, also gibt es nichts in einem Block, das ein lügender Miner aufblähen könnte.

## 2. Wie ein Block geboren wird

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

Jeder Pfeil, der scheitern kann, scheitert fail-closed: ein langsamer oder toter Endpunkt wandert die Endpunktkette weiter; ein Quorum, das nie zustande kommt, lässt den Block ehrlich unbeurteilt (der Miner probiert es erneut; nichts wird zu Unrecht gestrichen).

## 3. Die Crates

| Crate | Rolle in einer Zeile |
|---|---|
| `crates/tnet-core/` | **Die Regeln.** Blockformat, kanonische Serialisierung, Coinbase-Split (70/30), Staking-State-Machine, Difficulty-Retarget v1/v2, Governance, Wire-Codecs, Text-KATs (`vectors/tnet-core/`, zur Compile-Zeit `include_str!`) |
| `crates/tnet-node/` | **Die Maschine.** Die `vidid-genesis`-Binary: Gossip, binärer Ledger (VLDG), RPC, der GPU-Verify-Dienst, Snapshots, State-Proofs |
| `crates/f1-diff/` | **Der Schatten.** Ein unabhängiger Differential-Test-Ledger (ein breiterer Schatten der State-Folds plus eine globale Erhaltungs-Identität, die laut negativ ausschlägt, falls jemals Wert geschöpft wird); nur für Tests, nie in den Node gelinkt |
| `crates/tnet-second-impl/` | **Die zweite Implementierung.** Eine absichtlich naive Re-Derivation der State-Folds pro Konto, standalone gebaut (kein Workspace-Member) und per Differential-Testing gegen `tnet-core` abgeglichen — der Full-Ledger-Schatten lebt in `f1-diff` |
| `crates/bench-cpu/` | CPU-Mess-Harness (synthetische Daten, keine Chain, kein Netzwerk) |

`tnet-core` hängt von `pow2-pcg64` aus dem Schwester-Workspace [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) ab — ein relativer Pfad im Entwicklungs-Monorepo, eine per Tag gepinnte Git-Abhängigkeit in den veröffentlichten Standalone-Repos. Bis der Standalone-Export das umstellt, löst ein Standalone-Klon den Pfad über einen `vidi-kernels`-Checkout neben diesem Repository (die CI macht es genauso).

## 4. Das Vertrauensmodell der Verifikation (die ehrliche Obergrenze)

Die Inferenz eines Blocks wird von GPU-Verifier-Endpunkten neu berechnet; der annehmende Node vergleicht die signierten Ergebnisse der Endpunkte mit den im Block committeten Tokens und dem Logits-Digest. Der annehmende Node selbst führt das Modell nicht neu aus. Die Sicherheit beruht daher darauf, dass mindestens ein abgefragter Endpunkt ehrlich neu berechnet; bei `committee>=2` verlangt die Annahme signierte PASS-Stimmen von N unterschiedlichen Endpunkten. Endpunkt-Signaturen binden *wer* geantwortet hat, nicht dass die Antwort neu berechnet wurde — ein bösartiger Endpunkt, der die committeten Werte des Blocks zurückspiegelt, würde einen Node passieren, der ihm vertraut. Betreiber, die ihren eigenen Verifier betreiben, bekommen Selbst-Verifikation; der Default beim Deploy ist ein einzelner Endpunkt. Das ist die ehrliche Obergrenze der delegierten Verifikation: Antworten sind attribuierbar und die Arbeit ist unabhängig neu ausführbar — trustless ist sie nicht.

Verweise auf Abschnitte (Spec §N) zitieren die interne Mainnet-Genesis-Spec v0.3 (2026-11-17, nicht veröffentlicht); jede referenzierte Semantik ist in diesem Repository durch Tests, KATs und die Census/Fingerprint-Anker gepinnt.

## 5. Schnellstart: ein Scratch-Node in einer Minute

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Der Banner verkündet die Netzwerk-Identität, den Genesis-Anker (`anchor=7b222f342bdc5cef`) und die RPC-Listen-Zeile — diese letzte Zeile ist der Liveness-Check. `--selftest --mode solo` führt den Selbsttest zur Boot-Zeit aus (`anchor OK`) und beendet sich. Für ein Multi-Node-Mesh starte einen Ordering-Node und verbinde Follower über `--peer` mit ihm (siehe `--gossip` unten) — dieselbe Boot-Zeile, die die Quickstarts von [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) und [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) nutzen. Die Flag- und Environment-Tabellen unten sind die vollständige Bedienoberfläche.

## 6. Den Node betreiben (vidid-genesis)

Boot-Flags (jedes nimmt einen Wert, sofern nicht anders vermerkt):

| Flag | Bedeutung |
|---|---|
| `--mode` | **verpflichtend** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (die Pruned-Face; Snapshot-Catch-up rüstet Archive-/Pruned-Joins auf) |
| `--data` | Datadir (wird angelegt, falls sie fehlt; WAL + Ledger leben hier) |
| `--rpc` | Newline-JSON-RPC-Listenadresse (Default `127.0.0.1:9211`) |
| `--gossip` | Gossip-Listenadresse; `--peer <addr>` wiederholen, um bestehenden Peers beizutreten |
| `--miner-rpc` | GPU-Verify-Dienst-Endpunkt, den der Node abfragt |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | Verifier-Endpunkt-Pool, erlaubte Hosts, Map pro Höhe und die Committee-Größe N (eine Annahme verlangt signierte PASS-Stimmen von N unterschiedlichen Endpunkten; Default 2 — `--verify-committee 1` behält explizit den legacy seriellen Pfad und verlangt weiterhin ein signiertes Urteil) |
| `--selftest` | Selbsttest-Face zur Boot-Zeit |
| `--convert-ledger` | Legacy-Ledger-Konvertierungs-Face |
| `--version` / `-V` | gibt die Build-Versionszeile aus |

Umgebungsvariablen (alle optional; ungesetzt = Defaults):

| Variable | Bedeutung |
|---|---|
| `TN_TEST_SKIP_GPU` | betreibt den GPU-Verify-Stack in seinem reinen CPU-Test-Gate (Replica-Drills und CI; Produktions-Nodes setzen das nie) |
| `TN_REPLAY_ENFORCE` | Durchsetzung der Replay-Bindung — `0` ist ein **Report-only-Fluchtweg** (Verstöße werden geloggt, nicht abgewiesen; nutze es, um ein Test-Datadir auf einem neu gestarteten Baum wieder zu öffnen). Ungesetzt/anderer Wert = erzwungen: eine Replay-Zeile, die ihre Bindung verletzt, weist das Replay ab. Die Boot-Zeile verkündet die aufgelöste Face |
| `TN_EXPECT_NETWORK` | erwartete Netzwerk-ID — verweigert den Start (fail-closed), wenn die Chain mit einer anderen antwortet |
| `TN_VERIFY_QUIET_SECS` | Lese-Timeout für Verifier-Endpunkte in Sekunden (das Quiet-Fenster, bevor ein Endpunkt für tot erklärt wird; ein Gesamtbudget pro Aufruf sichert es ab, sodass ein langsam tröpfelnder Endpunkt die Annahme nicht für immer blockieren kann) |
| `TN_VERIFY_TOTAL_SECS` | Gesamt-Budget in Wanduhr-Zeit für einen Verify-Aufruf an einen Verifier-Endpunkt (Default `600`) — das Quiet-Fenster ist die Face pro Lesevorgang darin; ein langsam tröpfelnder Endpunkt kann die Annahme nicht über das Gesamt-Budget hinaus halten. Ein literales `0` erschöpft das Budget jedes Aufrufs sofort (Test-Face) |
| `TN_RPC_MAX_CONNS` | Obergrenze gleichzeitiger RPC-Verbindungen des Node (Default 64; Gossip hat seine eigenen Grenzen) |
| `TN_RPC_MAX_CONNS_PER_IP` | RPC-Obergrenze des Node pro Quell-IP (Default 16 — ein NAT-Haushalt mit laufenden hit-Verbindungen plus tip-Abfragen braucht den Spielraum) |
| `TN_HIT_HEARTBEAT` | Anwesenheit aktiviert den Hit-Heartbeat-Thread (die Verify-Recompute-Liveness-Zeile) |
| `TN_REAL_LEDGER` | Audit-Face: scannt den Live-Ledger nach Bindungsverstößen, Report-only |

Datadir-Layout (relativ zu `--data`):

| Datei | Inhalt |
|---|---|
| `genesis_ledger.vldg` | der binäre Ledger (VLDG-Record-Format, pro Block fsynced) |
| `genesis_ledger.jsonl` | Legacy-Line-JSON-Ledger-Face (v0.2-Ära / Audit-Tooling) |
| `wal.jsonl` | Write-Ahead-Log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | Snapshot-Buchhaltung (chunked Snapshot-Parts landen in `snapshot_parts/`) |

Das RPC ist dasselbe Newline-JSON-Protokoll, das auch das SDK spricht — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus das Miner-seitige `hit`-Annahme-Verb; siehe [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) für einen Client-Rundgang. Es gibt kein `--help`-Flag: ein unbekanntes Argument wird laut und namentlich abgewiesen (`vidid-genesis: unknown arg …`, Exit 2) — die Flag-Tabelle oben ist die autoritative Oberfläche.

## 7. Die Fail-closed-Faces

1. **Die Durability-Reihenfolge wird erzwungen, nicht erhofft.** Der Ledger-Append fsynced, bevor irgendein Memory-Swap passiert; die Mempool-WAL fsynced vor der Pool-Mutation; der Index-Schreibvorgang pro Block fsynced nach dem Ledger (Daten vor Index). Ein zerrissener letzter Ledger-Record wird bytegenau nach `.vldg.corrupt` quarantäniert und die Chain schneidet auf das verifizierte Präfix zurück — eine Beschädigung mitten in der Datei verweigert dagegen laut den Boot.
2. **Peers können den State nicht bewegen.** Relay-Gates laufen vor jeder State-Änderung; jeder Kandidaten-Block wird auf eine geklonte Projektion angewendet und erst committet, nachdem alle Gates passiert sind; Fork-Batches müssen vor der Indizierung zusammenhängend sein; die Reorg-Tiefe ist gedeckelt.
3. **Wire-Eingaben werden begrenzt, bevor sie geparst werden.** Der Transport kappt zuerst (Frame-, Line-, Chunk-, Blockgröße), Zählwerte werden gegen Header geprüft, unbekannte Arten/Tags/Flags fail-closed mit benannten Fehlern — erschöpfend gepinnt durch Hostile-Input-Drills und Fuzz-Korpora.
4. **Stimmen werden nach Signaturschlüssel gezählt, nicht nach Endpunkt.** Doppeltes PASS von einem Schlüssel an zwei Endpunkten wird beobachtet, aber nie gezählt; Urteile können nicht über Höhen hinweg replayt werden (die Höhe steckt im Signatur-Preimage).
5. **Unbegrenztes Wachstum wird verhindert.** Mempool, Peer-Tabellen, Teilnahme- und Pack-Tabellen, Snapshot-Staging, Caches — jeder Akkumulator ist gedeckelt, mit deterministischer Eviction.

## 8. Bauen und Testen

```sh
cargo test --release
```

Der Workspace baut aus einem frischen Clone — die Text-KATs sind committet, und es werden keine Modell-Gewichte oder generierten Vektoren gebraucht. Die Differential-Crates laufen standalone: `cargo test -p f1-diff` und, aus seinem eigenen Verzeichnis, `cargo test -p tnet-second-impl`.

Testnet-Tokens haben keinen Wert.

## Lizenz

Apache-2.0 — siehe [`LICENSE`](LICENSE).

**Wenn du diesen Code nutzt**, erlaubt dir Apache-2.0, ihn zu verwenden, zu modifizieren und weiterzuverteilen — auch in Closed-Source- und kommerziellen Produkten — ohne deine eigenen Änderungen zu veröffentlichen. Im Gegenzug halte die Zuschreibung sichtbar: liefere die [`LICENSE`](LICENSE) zusammen mit dem Code aus, halte die Copyright-/SPDX-Hinweise in den Quelldateien, halte die `NOTICE`-Inhalte, und markiere die Dateien, die du geändert hast. Du musst VIDI nicht in deiner Produkt-UI oder deinem Marketing nennen; die Pflicht hängt am verteilten Code. Du darfst den VIDI-Namen oder das Logo nicht so verwenden, als wäre dein Produkt offiziell.

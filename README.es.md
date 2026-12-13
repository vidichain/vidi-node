<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <strong>Español</strong> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> traducción sincronizada con `README.md` (canónico en inglés), estado 2026-12-12.

# vidi-node — la biblioteca de nodo y consenso de la cadena VIDI

Este repositorio contiene los dos programas que hacen de VIDI una cadena: **`tnet-core`**, la librería que define las reglas (qué es un bloque válido, cómo se calculan las comisiones y las recompensas, cómo cambia el estado), y **`vidid-genesis`**, el binario de nodo que ejecuta esas reglas — acepta bloques, atiende clientes y delega el trabajo de GPU de la verificación. Leído de arriba abajo, este archivo describe qué es la cadena y cómo ejecutar una.

## 1. Concepto central

VIDI es una moneda de lanzamiento justo cuya prueba de trabajo es **inferencia int8 real de un modelo de lenguaje** (la matemática vive en [`vidi-kernels`](https://github.com/vidichain/vidi-kernels); el minero vive en [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Un bloque afirma "este trabajo de GPU se hizo y produjo exactamente estas salidas". El trabajo del nodo es decidir — para cada afirmación — si eso es cierto, sin fiarse del que la afirma:

1. **Las capas baratas primero.** Estructura, alturas, firmas, esquemas de comisiones, objetivos de dificultad — todo lo comprobable sin una GPU se comprueba antes de que ocurra nada caro.
2. **La capa cara se recalcula, no se cree.** La inferencia se vuelve a ejecutar en puntos finales verificadores de GPU independientes (el comité de verificación); un bloque se acepta solo cuando suficientes puntos finales distintos, atribuidos por firma, votan PASS sobre los mismos tokens y digests.
3. **Todo es fail-closed.** Un fallo de parseo, un timeout, un quórum perdido, un registro del ledger roto — cada anomalía se niega ruidosamente en lugar de adivinar. Un quórum de verificación por debajo del tamaño del comité significa que un bloque *no* se acepta, nunca "aceptado de todos modos".

Las recompensas las fija el protocolo, no la opinión de este código: 70% de cada bloque va al minero, 30% a los stakers, 0% a los desarrolladores — para siempre. La coinbase se *deriva de la altura del bloque*, no viaja dentro del bloque, así que no hay nada en un bloque que un minero mentiroso pueda inflar.

## 2. Cómo nace un bloque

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

Cada flecha que puede fallar, falla cerrada: un punto final lento o muerto recorre la cadena de puntos finales; un quórum que nunca se completa deja el bloque honestamente sin juzgar (el minero reintenta; nada queda tachado por error).

## 3. Los crates

| crate | papel en una línea |
|---|---|
| `crates/tnet-core/` | **Las reglas.** Formato de bloque, serialización canónica, reparto de coinbase (70/30), máquina de estados de staking, retarget de dificultad v1/v2, gobernanza, codecs de wire, KATs de texto (`vectors/tnet-core/`, `include_str!` en tiempo de compilación) |
| `crates/tnet-node/` | **La máquina.** El binario `vidid-genesis`: gossip, ledger binario (VLDG), RPC, el servicio de verificación GPU, snapshots, pruebas de estado |
| `crates/f1-diff/` | **La sombra.** Un ledger de pruebas diferenciales independiente (una sombra más amplia de los folds de estado + una identidad global de conservación que se pone negativa ruidosamente si algún día se acuña valor); solo para tests, nunca enlazado en el nodo |
| `crates/tnet-second-impl/` | **La segunda implementación.** Una re-derivación deliberadamente ingenua por cuenta de los folds de estado, construida standalone (no es miembro del workspace) y contrastada contra `tnet-core` mediante tests diferenciales — la sombra del ledger completo vive en `f1-diff` |
| `crates/bench-cpu/` | Arnés de medición de CPU (datos sintéticos, sin cadena, sin red) |

`tnet-core` depende de `pow2-pcg64` del workspace hermano [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — una ruta relativa dentro del monorepo de desarrollo, una dependencia de git fijada por tag en los repos standalone publicados. Hasta que la exportación standalone lo cambie, un clon standalone resuelve la ruta mediante un checkout de `vidi-kernels` junto a este repositorio (la CI hace lo mismo).

## 4. El modelo de confianza de la verificación (el techo honesto)

La inferencia de un bloque se recalcula en puntos finales verificadores de GPU; el nodo que acepta compara los resultados firmados de los puntos finales con los tokens que el bloque compromete y el digest de logits. El nodo que acepta no vuelve a ejecutar el modelo por sí mismo. La seguridad descansa, por tanto, en que al menos un punto final consultado recalcule honestamente; con `committee>=2`, la aceptación exige votos PASS firmados de N puntos finales distintos. Las firmas de los puntos finales ligan *quién* respondió, no que la respuesta se recalculara — un punto final malicioso que repita los valores comprometidos del bloque pasaría ante un nodo que se fíe de él. Los operadores que corren su propio verificador obtienen autoverificación; el valor por defecto en el despliegue es un único punto final. Este es el techo honesto de la verificación delegada: las respuestas son atribuibles y el trabajo se puede volver a ejecutar de forma independiente — no es trustless.

Las referencias a secciones (spec §N) citan la spec de génesis de mainnet interna v0.3 (2026-11-17, no publicada); cada semántica referenciada queda fijada en este repositorio por tests, KATs y los anclas de censo/huella.

## 5. Inicio rápido: un nodo de prueba en un minuto

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

El banner anuncia la identidad de la red, el ancla de génesis (`anchor=7b222f342bdc5cef`) y la línea de escucha RPC — esa última línea es la comprobación de vida. `--selftest --mode solo` ejecuta la autoprueba de arranque (`anchor OK`) y sale. Para una malla de varios nodos, arranca un nodo ordering y une followers a él con `--peer` (ver `--gossip` abajo) — la misma línea de arranque que usan los inicios rápidos de [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) y [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Las tablas de flags y de variables de entorno de abajo son toda la superficie de operación.

## 6. Operar el nodo (vidid-genesis)

Flags de arranque (cada uno toma un valor salvo los marcados):

| flag | significado |
|---|---|
| `--mode` | **obligatorio** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (la cara pruned; la puesta al día por snapshot actualiza los joins archive/pruned) |
| `--data` | datadir (se crea si falta; WAL + ledger viven aquí) |
| `--rpc` | dirección de escucha RPC newline-JSON (por defecto `127.0.0.1:9211`) |
| `--gossip` | dirección de escucha gossip; repite `--peer <addr>` para unirte a peers existentes |
| `--miner-rpc` | punto final del servicio de verificación GPU que consulta el nodo |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool de puntos finales verificadores, hosts permitidos, mapa por altura y el tamaño del comité N (una aceptación exige votos PASS firmados de N puntos finales distintos; por defecto 2 — `--verify-committee 1` conserva explícitamente la ruta serial legada, que sigue exigiendo un veredicto firmado) |
| `--selftest` | cara de autoprueba al arrancar |
| `--convert-ledger` | cara de conversión del ledger legado |
| `--version` / `-V` | imprime la línea de versión del build |

Variables de entorno (todas opcionales; sin valor = valores por defecto):

| variable | significado |
|---|---|
| `TN_TEST_SKIP_GPU` | corre el stack de verificación GPU en su compuerta de test solo-CPU (drills de réplica y CI; los nodos de producción jamás la fijan) |
| `TN_REPLAY_ENFORCE` | exigencia del enlace de replay — `0` es una **válvula de escape de solo informe** (las violaciones se registran, no se rechazan; úsalo para reabrir un datadir de test sobre un árbol reiniciado). Sin valor/otro = exigido: una fila repetida que viole su enlace rechaza el replay. La línea de arranque anuncia la cara resuelta |
| `TN_EXPECT_NETWORK` | id de red esperada — se niega a arrancar (fail-closed) si la cadena responde con otra |
| `TN_VERIFY_QUIET_SECS` | timeout de lectura de los puntos finales verificadores en segundos (la ventana silenciosa antes de declarar muerto un punto final; un presupuesto total por llamada la respalda, de modo que un punto final que gotea despacio no pueda retener la aceptación para siempre) |
| `TN_VERIFY_TOTAL_SECS` | presupuesto total de reloj de pared para una llamada de verificación de punto final verificador (por defecto `600`) — la ventana silenciosa es la cara por lectura dentro de ella; un punto final que gotea despacio no puede retener la aceptación más allá del total. Un `0` literal agota el presupuesto de cada llamada de inmediato (cara de prueba) |
| `TN_RPC_MAX_CONNS` | límite de conexiones simultáneas del RPC del nodo (por defecto 64; gossip tiene sus propios límites) |
| `TN_RPC_MAX_CONNS_PER_IP` | límite del RPC del nodo por IP de origen (por defecto 16 — un hogar NAT con conexiones hit en curso más consultas de tip necesita el margen) |
| `TN_HIT_HEARTBEAT` | su presencia activa el hilo de latido de hit (la línea de vida de re-cómputo de verificación) |
| `TN_REAL_LEDGER` | cara de auditoría: escanea el ledger vivo buscando violaciones del enlace, solo informe |

Distribución del datadir (relativa a `--data`):

| archivo | contenidos |
|---|---|
| `genesis_ledger.vldg` | el ledger binario (formato de registro VLDG, con fsync por bloque) |
| `genesis_ledger.jsonl` | cara de ledger line-JSON legada (era v0.2 / herramientas de auditoría) |
| `wal.jsonl` | registro de escritura anticipada (write-ahead log) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | contabilidad de snapshots (las partes de snapshot troceadas aterrizan en `snapshot_parts/`) |

El RPC es el mismo protocolo newline-JSON que habla el SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` más el verbo de aceptación orientado al minero `hit`; consulta [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) para un recorrido de cliente. No hay flag `--help`: un argumento desconocido se rechaza ruidosamente, por su nombre (`vidid-genesis: unknown arg …`, código de salida 2) — la tabla de flags de arriba es la superficie autoritativa.

## 7. Las caras fail-closed

1. **El orden de durabilidad se exige, no se espera.** El append al ledger hace fsync antes de cualquier intercambio de memoria; la WAL del mempool hace fsync antes de la mutación del pool; la escritura de índice por bloque hace fsync después del ledger (datos antes de índice). Un último registro de ledger roto se pone en cuarentena byte a byte en `.vldg.corrupt` y la cadena se trunca al prefijo verificado — la corrupción a mitad de archivo, en cambio, se niega al arranque ruidosamente.
2. **Los peers no pueden mover el estado.** Las compuertas de relay corren antes de cualquier cambio de estado; cada bloque candidato se aplica sobre una proyección clonada y solo se compromete después de que todas las compuertas pasen; los lotes de fork deben ser contiguos antes de indexar; la profundidad de reorg está acotada.
3. **Las entradas de wire se acotan antes de parsearse.** El transporte recorta primero (tamaño de frame, de línea, de chunk, de bloque), los conteos se comprueban contra cabeceras, los tipos/tags/flags desconocidos fallan de forma cerrada con errores con nombre — fijados exhaustivamente por drills de entradas hostiles y corpus de fuzz.
4. **Los votos se cuentan por clave de firmante, no por punto final.** Un PASS duplicado de una misma clave en dos puntos finales se observa pero nunca se cuenta; los veredictos no se pueden repetir entre alturas (la altura va dentro del preimage de la firma).
5. **El crecimiento sin límites se previene.** Mempool, tablas de peers, tablas de participación y de pack, preparación de snapshots, cachés — cada acumulador está acotado con expulsión determinista.

## 8. Construir y probar

```sh
cargo test --release
```

El workspace se construye desde un clon fresco — los KATs de texto están en el repositorio y no hacen falta pesos de modelo ni vectores generados. Los crates diferenciales corren standalone: `cargo test -p f1-diff` y, desde su propio directorio, `cargo test -p tnet-second-impl`.

Los tokens del testnet no tienen valor.

## Licencia

Apache-2.0 — ver [`LICENSE`](LICENSE).

**Si usas este código**, Apache-2.0 te permite usarlo, modificarlo y redistribuirlo — incluidos productos cerrados y comerciales — sin publicar tus propios cambios. A cambio, mantén la atribución visible: envía el [`LICENSE`](LICENSE) junto con el código, conserva los avisos de copyright/SPDX en los archivos fuente, conserva el contenido de `NOTICE`, y marca los archivos que cambies. No tienes que acreditar a VIDI en la interfaz o el marketing de tu producto; la obligación se adhiere al código distribuido. No puedes usar el nombre o el logo de VIDI como si tu producto fuera oficial.

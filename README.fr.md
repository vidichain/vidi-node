<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <strong>Français</strong> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Traduction synchronisée avec `README.md` (canon anglais), en date du 2026-12-12.

# vidi-node — la bibliothèque de nœud et de consensus de la chaîne VIDI

Ce dépôt contient les deux programmes qui font de VIDI une chaîne : **`tnet-core`**, la bibliothèque qui définit les règles (ce qu'est un bloc valide, comment les frais et les récompenses sont calculés, comment l'état change), et **`vidid-genesis`**, le binaire de nœud qui exécute ces règles — il accepte les blocs, sert les clients et délègue le travail GPU de la vérification. Lu de haut en bas, ce fichier décrit ce qu'est la chaîne et comment en exécuter une.

## 1. Concept central

VIDI est une pièce à lancement équitable dont la preuve de travail est une **véritable inférence int8 de modèle de langage** (les mathématiques vivent dans [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) ; le miner vit dans [`vidi-mine`](https://github.com/vidichain/vidi-mine)). Un bloc affirme « ce travail GPU a été effectué et a produit exactement ces sorties ». Le travail du nœud est de décider — pour chaque claim — si c'est vrai, sans faire confiance à celui qui l'affirme :

1. **Les couches bon marché d'abord.** Structure, hauteurs, signatures, barèmes de frais, cibles de difficulté — tout ce qui est vérifiable sans GPU est vérifié avant que quoi que ce soit de coûteux ne se produise.
2. **La couche coûteuse est recalculée, pas crue.** L'inférence est réexécutée par des points de terminaison vérificateurs GPU indépendants (le comité de vérification) ; un bloc n'est accepté que lorsque suffisamment de points de terminaison distincts, attribués par signature, votent PASS sur les mêmes tokens et digests.
3. **Tout est fail-closed.** Un échec d'analyse, un dépassement de délai, un quorum manqué, un enregistrement de registre déchiré — chaque anomalie refuse bruyamment plutôt que de deviner. Un quorum de vérification inférieur à la taille du comité signifie qu'un bloc n'est *pas* accepté, jamais « accepté quand même ».

Les récompenses sont fixées par le protocole, pas par l'opinion de ce code : 70 % de chaque bloc vont au miner, 30 % aux stakers, 0 % aux développeurs — pour toujours. La coinbase est *dérivée de la hauteur du bloc*, non portée dans le bloc, si bien qu'il n'y a rien dans un bloc qu'un miner menteur pourrait gonfler.

## 2. Comment un bloc naît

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

Chaque flèche qui peut échouer échoue de façon close : un point de terminaison lent ou mort parcourt la chaîne des points de terminaison ; un quorum qui ne s'achève jamais laisse le bloc honnêtement non jugé (le miner réessaie ; rien n'est rayé à tort).

## 3. Les crates

| crate | rôle en une ligne |
|---|---|
| `crates/tnet-core/` | **Les règles.** Format de bloc, sérialisation canonique, partage de coinbase (70/30), machine à états de staking, retarget de difficulté v1/v2, gouvernance, codecs wire, KATs texte (`vectors/tnet-core/`, `include_str!` à la compilation) |
| `crates/tnet-node/` | **La machine.** Le binaire `vidid-genesis` : gossip, registre binaire (VLDG), RPC, le service de vérification GPU, instantanés, preuves d'état |
| `crates/f1-diff/` | **L'ombre.** Un registre de tests différentiels indépendant (une ombre plus large des replis d'état + une identité de conservation globale qui passe bruyamment au négatif si de la valeur est jamais créée) ; test uniquement, jamais lié dans le nœud |
| `crates/tnet-second-impl/` | **La deuxième implémentation.** Une re-dérivation délibérément naïve par compte des replis d'état, construite en autonome (pas un membre du workspace) et contre-vérifiée contre `tnet-core` par tests différentiels — l'ombre du registre complet vit dans `f1-diff` |
| `crates/bench-cpu/` | Harnais de mesure CPU (données synthétiques, pas de chaîne, pas de réseau) |

`tnet-core` dépend de `pow2-pcg64` de l'espace de travail sœur [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) — un chemin relatif dans le monorepo de développement, une dépendance git épinglée par tag dans les dépôts autonomes publiés. Jusqu'à ce que l'export autonome bascule, un clone autonome résout le chemin via un checkout de `vidi-kernels` à côté de ce dépôt (la CI fait de même).

## 4. Le modèle de confiance de la vérification (le plafond honnête)

L'inférence d'un bloc est recalculée par des points de terminaison vérificateurs GPU ; le nœud acceptant compare les résultats signés des points de terminaison aux tokens commis par le bloc et au digest des logits. Le nœud acceptant ne réexécute pas lui-même le modèle. La sûreté repose donc sur au moins un point de terminaison interrogé qui recalcule honnêtement ; avec `committee>=2`, l'acceptation exige les votes PASS signés de N points de terminaison distincts. Les signatures des points de terminaison lient *qui* a répondu, non que la réponse ait été recalculée — un point de terminaison malveillant qui renvoie les valeurs commises par le bloc passerait auprès d'un nœud qui lui fait confiance. Les opérateurs qui font tourner leur propre vérificateur obtiennent l'auto-vérification ; le défaut au déploiement est un point de terminaison unique. C'est le plafond honnête de la vérification déléguée : les réponses sont attribuables et le travail est réexécutable de façon indépendante — ce n'est pas trustless.

Les références aux sections (spec §N) citent la spec de genesis mainnet interne v0.3 (2026-11-17, non publiée) ; chaque sémantique référencée est épinglée dans ce dépôt par des tests, des KATs et les ancres de recensement/empreinte.

## 5. Démarrage rapide : un nœud jetable en une minute

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

La bannière annonce l'identité du réseau, l'ancre de genesis (`anchor=6eb7f8a6602e234e`) et la ligne d'écoute RPC — cette dernière ligne est le contrôle de vivacité. `--selftest --mode solo` exécute l'auto-test au démarrage (`anchor OK`) et sort. Pour un maillage multi-nœuds, démarrez un nœud ordering et joignez-lui des followers avec `--peer` (voir `--gossip` plus bas) — la même ligne de démarrage qu'utilisent les démarrages rapides de [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) et [`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Les tables des drapeaux et des variables d'environnement plus bas sont toute la surface d'exploitation.

## 6. Exploiter le nœud (vidid-genesis)

Drapeaux de démarrage (chacun prend une valeur sauf mention contraire) :

| drapeau | signification |
|---|---|
| `--mode` | **obligatoire** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (la face pruned ; le rattrapage par instantané met à niveau les jointures archive/pruned) |
| `--data` | datadir (créé s'il manque ; WAL + registre vivent ici) |
| `--rpc` | adresse d'écoute RPC newline-JSON (défaut `127.0.0.1:9211`) |
| `--gossip` | adresse d'écoute gossip ; répétez `--peer <addr>` pour rejoindre des pairs existants |
| `--miner-rpc` | point de terminaison du service de vérification GPU que le nœud interroge |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | pool de points de terminaison vérificateurs, hôtes autorisés, carte par hauteur, et la taille du comité N (une acceptation exige les votes PASS signés de N points de terminaison distincts ; défaut 2 — `--verify-committee 1` garde explicitement le chemin sériel hérité, exigeant toujours un verdict signé) |
| `--selftest` | face d'auto-test au démarrage |
| `--convert-ledger` | face de conversion du registre hérité |
| `--version` / `-V` | affiche la ligne de version du build |

Variables d'environnement (toutes optionnelles ; non définie = défauts) :

| variable | signification |
|---|---|
| `TN_TEST_SKIP_GPU` | fait tourner la pile de vérification GPU dans son garde-fou de test CPU seul (exercices de réplique et CI ; les nœuds de production ne le définissent jamais) |
| `TN_REPLAY_ENFORCE` | application de la liaison de rejeu — `0` est une **porte de secours rapport-seul** (les violations sont journalisées, pas rejetées ; utilisez-le pour rouvrir un datadir de test sur un arbre redémarré). Non défini/autre = appliqué : une ligne rejouée qui viole sa liaison rejette le rejeu. La ligne de démarrage annonce la face résolue |
| `TN_EXPECT_NETWORK` | identité de réseau attendue — refuse de démarrer (fail-closed) si la chaîne répond avec une autre |
| `TN_VERIFY_QUIET_SECS` | délai d'attente de lecture des points de terminaison vérificateurs en secondes (la fenêtre silencieuse avant qu'un point de terminaison soit jugé mort ; un budget total par appel le soutient, si bien qu'un point de terminaison au filet lent ne peut pas retenir l'acceptation pour toujours) |
| `TN_VERIFY_TOTAL_SECS` | budget total en temps mural pour un appel de vérification d'un point de terminaison vérificateur (défaut `600`) — la fenêtre silencieuse est la face par lecture à l'intérieur ; un point de terminaison au filet lent ne peut pas retenir l'acceptation au-delà du total. Un `0` littéral épuise immédiatement le budget de chaque appel (face de test) |
| `TN_RPC_MAX_CONNS` | plafond de connexions simultanées du RPC du nœud (défaut 64 ; gossip a ses propres limites) |
| `TN_RPC_MAX_CONNS_PER_IP` | plafond du RPC du nœud par IP source (défaut 16 — un foyer NAT avec des connexions hit en cours plus des sondages de tip a besoin de la marge) |
| `TN_HIT_HEARTBEAT` | sa présence active le thread de battement de hit (la ligne de vivacité de recalcul de vérification) |
| `TN_REAL_LEDGER` | face d'audit : scanne le registre vivant à la recherche de violations de liaison, rapport-seul |

Disposition du datadir (relatif à `--data`) :

| fichier | contenus |
|---|---|
| `genesis_ledger.vldg` | le registre binaire (format d'enregistrement VLDG, fsyncé par bloc) |
| `genesis_ledger.jsonl` | face de registre line-JSON héritée (ère v0.2 / outillage d'audit) |
| `wal.jsonl` | journal à écriture anticipée |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | comptabilité des instantanés (les parties d'instantané en blocs atterrissent dans `snapshot_parts/`) |

Le RPC est le même protocole newline-JSON que parle le SDK — `tip` / `acct` / `pool` / `submit` / `template` / `status` plus le verbe d'acceptation côté miner `hit` ; voir [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) pour une visite guidée côté client. Il n'y a pas de drapeau `--help` : un argument inconnu est refusé bruyamment, en le nommant (`vidid-genesis: unknown arg …`, code de sortie 2) — la table des drapeaux plus haut est la surface faisant autorité.

## 7. Les faces fail-closed

1. **L'ordre de durabilité est imposé, pas espéré.** L'ajout au registre fsyncé avant tout échange de mémoire ; la WAL du mempool fsyncée avant toute mutation du pool ; l'écriture d'index par bloc fsyncée après le registre (données avant index). Un dernier enregistrement de registre déchiré est mis en quarantaine à l'octet près dans `.vldg.corrupt` et la chaîne tronque au préfixe vérifié — une corruption au milieu du fichier refuse au contraire le démarrage bruyamment.
2. **Les pairs ne peuvent pas déplacer l'état.** Les portes de relais s'exécutent avant tout changement d'état ; chaque bloc candidat est appliqué à une projection clonée et n'est commis qu'après que chaque porte est passée ; les lots de fork doivent être contigus avant l'indexation ; la profondeur de reorg est plafonnée.
3. **Les entrées wire sont bornées avant d'être analysées.** Le transport plafonne d'abord (taille de trame, de ligne, de bloc de chunk, de bloc), les comptes sont vérifiés contre les en-têtes, les genres/balises/drapeaux inconnus échouent de façon close avec des erreurs nommées — épinglés de façon exhaustive par des exercices d'entrées hostiles et des corpus de fuzz.
4. **Les votes sont comptés par clé de signataire, pas par point de terminaison.** Un PASS dupliqué d'une même clé à deux points de terminaison est observé mais jamais compté ; les verdicts ne peuvent pas être rejoués entre hauteurs (la hauteur est dans le préimage de la signature).
5. **La croissance non bornée est empêchée.** Mempool, tables de pairs, tables de participation et de pack, mise en scène des instantanés, caches — chaque accumulateur est plafonné avec éviction déterministe.

## 8. Construire et tester

```sh
cargo test --release
```

L'espace de travail se construit depuis un clone frais — les KATs texte sont commises et aucun poids de modèle ni vecteur généré n'est nécessaire. Les crates différentielles s'exécutent en autonome : `cargo test -p f1-diff` et, depuis son propre répertoire, `cargo test -p tnet-second-impl`.

Les tokens de testnet n'ont aucune valeur.

## Licence

Apache-2.0 — voir [`LICENSE`](LICENSE).

**Si vous utilisez ce code**, Apache-2.0 vous permet de l'utiliser, de le modifier et de le redistribuer — y compris dans des produits propriétaires et commerciaux — sans publier vos propres modifications. En contrepartie, gardez l'attribution visible : livrez la [`LICENSE`](LICENSE) avec le code, conservez les mentions copyright/SPDX dans les fichiers sources, conservez le contenu de `NOTICE`, et marquez les fichiers que vous avez modifiés. Vous n'êtes pas obligé de créditer VIDI dans l'interface de votre produit ou votre marketing ; l'obligation s'attache au code distribué. Vous ne pouvez pas utiliser le nom ou le logo VIDI comme si votre produit était officiel.

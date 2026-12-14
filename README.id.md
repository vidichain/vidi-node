<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <strong>Bahasa Indonesia</strong> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> Terjemahan ini disinkronkan dengan `README.md` (kanonik bahasa Inggris), status 2026-12-12.

# vidi-node — node dan pustaka konsensus dari rantai VIDI

Repositori ini memuat dua program yang menjadikan VIDI sebuah rantai: **`tnet-core`**,
pustaka yang mendefinisikan aturan (apa itu blok yang valid, bagaimana biaya dan hadiah
dihitung, bagaimana status berubah), dan **`vidid-genesis`**, biner node yang menjalankan
aturan itu — menerima blok, melayani klien, dan mendelegasikan kerja GPU verifikasi.
Dibaca dari atas ke bawah, berkas ini menjelaskan apa itu rantai ini dan bagaimana
menjalankan satu node.

## 1. Konsep inti

VIDI adalah koin fair launch yang bukti kerjanya adalah **inferensi int8 model bahasa
yang sungguhan** (matematikanya tinggal di
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels); miner-nya tinggal di
[`vidi-mine`](https://github.com/vidichain/vidi-mine)). Sebuah blok mengklaim "kerja
GPU ini sudah dikerjakan dan menghasilkan keluaran-keluaran persis ini". Tugas node
adalah memutuskan — untuk setiap klaim — apakah itu benar, tanpa mempercayai pengklaim:

1. **Lapisan murah dulu.** Struktur, tinggi, tanda-tangan, jadwal biaya, target
   kesulitan — semua yang bisa diperiksa tanpa GPU diperiksa sebelum apa pun yang
   mahal terjadi.
2. **Lapisan mahal dihitung-ulang, bukan dipercayai.** Inferensi dijalankan-ulang oleh
   endpoint verifikator GPU yang independen (komite verifikasi); blok diterima hanya
   ketika cukup banyak endpoint yang berbeda, teratribusi-tanda-tangan, memilih PASS
   pada tokens dan digest yang sama.
3. **Segalanya fail-closed.** Kegagalan parse, timeout, kuorum tidak tercapai, rekaman
   ledger yang robek — setiap anomali menolak dengan lantang alih-alih menebak. Kuorum
   verifikasi di bawah ukuran komite berarti blok *tidak* diterima, bukan pernah
   "diterima juga".

Hadiah ditetapkan oleh protokol, bukan oleh pendapat kode ini: 70% dari setiap blok
untuk miner, 30% untuk staker, 0% untuk pengembang — selamanya. Coinbase *diturunkan
dari tinggi blok*, tidak dibawa di dalam blok, sehingga tidak ada apa pun di dalam
blok yang bisa digelembungkan oleh miner yang berbohong.

## 2. Bagaimana sebuah blok lahir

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

Setiap panah yang bisa gagal, gagal tertutup: endpoint yang lambat atau mati berjalan
menyusuri rantai endpoint; kuorum yang tak pernah selesai membiarkan blok jujur dalam
keadaan tak-diputus (miner mencoba-ulang; tidak ada apa pun yang dipukul karena
keliru).

## 3. Crate-crate

| crate | peran sebaris |
|---|---|
| `crates/tnet-core/` | **Aturan.** Format blok, serialisasi kanonik, pemecahan coinbase (70/30), mesin status staking, retarget kesulitan v1/v2, tata kelola, codec wire, KAT teks (`vectors/tnet-core/`, `include_str!` pada waktu kompilasi) |
| `crates/tnet-node/` | **Mesin.** Biner `vidid-genesis`: gossip, ledger biner (VLDG), RPC, layanan verifikasi GPU, snapshot, bukti status |
| `crates/f1-diff/` | **Bayangan.** Ledger uji-diferensial yang independen (bayangan lipatan-status yang lebih luas + satu identitas konservasi global yang menjadi negatif dengan lantang jika nilai pernah dicetak-ulang); khusus-uji, tak pernah ditautkan ke node |
| `crates/tnet-second-impl/` | **Implementasi kedua.** Penurunan-ulang per-akun yang sengaja naif atas lipatan-status, dibangun berdiri-sendiri (bukan anggota workspace) dan disilang-periksa terhadap `tnet-core` lewat pengujian diferensial — bayangan ledger-penuh tinggal di `f1-diff` |
| `crates/bench-cpu/` | Harness pengukuran CPU (data sintetis, tanpa rantai, tanpa jaringan) |

`tnet-core` bergantung pada `pow2-pcg64` dari workspace
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) yang bersaudara — jalur
relatif di dalam monorepo pengembangan, dependensi git yang disematkan per-tag di
repositori mandiri yang dipublikasikan. Hingga ekspor mandiri mengalihkannya, klon mandiri menyelesaikan jalur melalui checkout `vidi-kernels` di samping repositori ini (CI melakukan hal yang sama).

## 4. Model kepercayaan verifikasi (pagar atas yang jujur)

Inferensi sebuah blok dihitung-ulang oleh endpoint verifikator GPU; node yang menerima
membandingkan hasil ber-tanda-tangan milik endpoint dengan tokens yang dikomit blok dan
digest logits. Node penerima sendiri tidak menjalankan-ulang model. Karena itu
keselamatan bersandar pada setidaknya satu endpoint yang ditanya menghitung-ulang
dengan jujur; dengan `committee>=2`, penerimaan menuntut pasukan PASS ber-tanda-tangan
dari N endpoint yang berbeda. Tanda-tangan endpoint mengikat *siapa* yang menjawab,
bukan bahwa jawabannya dihitung-ulang — endpoint jahat yang menggema nilai terkomit
blok akan lolos melewati node yang mempercayainya. Operator yang menjalankan
verifikator sendiri mendapat verifikasi-diri; bawaan waktu-deploy adalah satu endpoint.
Inilah pagar atas yang jujur dari verifikasi yang didelegasikan: jawaban dapat
diatribusikan dan pekerjaannya dapat dijalankan-ulang secara independen — ia tidak
trustless.

Rujukan bagian (spec §N) merujuk spec genesis mainnet internal v0.3 (2026-11-17, tidak
dipublikasikan); setiap semantik yang dirujuk dikunci di repositori ini oleh
pengujian, KAT, dan jangkar sensus/sidik-jari.

## 5. Mulai cepat: node coba-coba dalam satu menit

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Banner mengumumkan identitas jaringan, jangkar genesis
(`anchor=6eb7f8a6602e234e`), dan baris dengar RPC — baris terakhir itulah pemeriksaan
hidup. `--selftest --mode solo` menjalankan uji-diri waktu-boot (`anchor OK`) dan
keluar. Untuk mesh banyak-node, bootkan node ordering dan gabungkan follower-follower
ke situ dengan `--peer` (lihat `--gossip` di bawah) — baris boot yang sama yang
dipakai quickstart [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) dan
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk). Tabel flag dan tabel
variabel-lingkungan di bawah adalah permukaan operasi lengkapnya.

## 6. Mengoperasikan node (vidid-genesis)

Flag boot (masing-masing mengambil satu nilai kecuali yang dicatat):

| flag | makna |
|---|---|
| `--mode` | **wajib** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (muka pruned; kejar-kejaran snapshot meng-upgrade keikutsertaan archive/pruned) |
| `--data` | datadir (dibuat bila absen; WAL + ledger tinggal di sini) |
| `--rpc` | alamat dengar RPC newline-JSON (bawaan `127.0.0.1:9211`) |
| `--gossip` | alamat dengar gossip; ulangi `--peer <addr>` untuk bergabung ke peer yang sudah ada |
| `--miner-rpc` | endpoint layanan verifikasi GPU yang ditanya node |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | kolam endpoint verifikator, host yang diizinkan, peta per-tinggi, dan ukuran komite N (satu penerimaan menuntut pasukan PASS ber-tanda-tangan dari N endpoint berbeda; bawaan 2 — `--verify-committee 1` secara eksplisit mempertahankan jalur serial warisan, yang tetap menuntut putusan ber-tanda-tangan) |
| `--selftest` | muka uji-diri waktu-boot |
| `--convert-ledger` | muka konversi ledger warisan |
| `--version` / `-V` | cetak baris versi build |

Variabel lingkungan (semuanya opsional; tak diisi = bawaan):

| variabel | makna |
|---|---|
| `TN_TEST_SKIP_GPU` | jalankan stack verifikasi GPU di gerbang uji hanya-CPU-nya (drill replika dan CI; node produksi tak pernah menyetel ini) |
| `TN_REPLAY_ENFORCE` | penegakan pengikatan replay — `0` adalah pintu kabur **hanya-lapor** (pelanggaran dicatat, bukan ditolak; pakai untuk membuka-ulang datadir uji pada pohon yang di-restart). Tak-diisi/lainnya = ditegakkan: baris replay yang melanggar pengikatannya menolak replay. Baris boot mengumumkan muka yang terurai |
| `TN_EXPECT_NETWORK` | id jaringan yang diharapkan — menolak berjalan (fail-closed) bila rantai menjawab dengan yang berbeda |
| `TN_VERIFY_QUIET_SECS` | timeout baca endpoint verifikator dalam detik (jendela sunyi sebelum sebuah endpoint dihukum mati; anggaran total per-panggilan menyusulnya, sehingga endpoint yang menetes pelan tak bisa menahan penerimaan selamanya) |
| `TN_VERIFY_TOTAL_SECS` | anggaran total waktu jam-dinding untuk satu panggilan verifikasi endpoint verifikator (bawaan `600`) — jendela sunyi adalah muka per-bacaan di dalamnya; endpoint yang menetes pelan tak bisa menahan penerimaan melewati total. Literal `0` memberi anggaran nol ke setiap panggilan seketika (muka uji) |
| `TN_RPC_MAX_CONNS` | batas koneksi serentak RPC node (bawaan 64; gossip punya batasnya sendiri) |
| `TN_RPC_MAX_CONNS_PER_IP` | batas RPC node per-IP-sumber (bawaan 16 — satu rumah tangga di balik NAT dengan koneksi `hit` yang sedang berjalan plus polling `tip` butuh ruang ekstra ini) |
| `TN_HIT_HEARTBEAT` | kehadirannya mengaktifkan utas hit-heartbeat (baris hidup verify-recompute) |
| `TN_REAL_LEDGER` | muka audit: pindai ledger yang hidup mencari pelanggaran pengikatan, hanya-lapor |

Tata letak datadir (relatif terhadap `--data`):

| berkas | isi |
|---|---|
| `genesis_ledger.vldg` | ledger biner (format rekaman VLDG, fsync per blok) |
| `genesis_ledger.jsonl` | muka ledger line-JSON warisan (era v0.2 / perkakas audit) |
| `wal.jsonl` | write-ahead log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | pembukuan snapshot (potongan snapshot ber-chunk mendarat di `snapshot_parts/`) |

RPC adalah protokol newline-JSON yang sama yang diucapkan SDK — `tip` / `acct` /
`pool` / `submit` / `template` / `status` plus kata-kerja terima `hit` yang menghadap
miner; lihat [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) untuk jalan-jalan
klien. Tidak ada flag `--help`: argumen yang tak dikenal ditolak lantang sambil
menyebut namanya (`vidid-genesis: unknown arg …`, kode keluar 2) — tabel flag di atas
adalah permukaan yang otoritatif.

## 7. Muka-muka fail-closed

1. **Urutan ketahanan ditegakkan, bukan diharapkan.** Tambahan ledger melakukan fsync
   sebelum pertukaran-memori apa pun; WAL mempool melakukan fsync sebelum mutasi
   kolam; penulisan indeks per-blok melakukan fsync setelah ledger (data sebelum
   indeks). Rekaman ledger terakhir yang robek dikarantina byte-exact ke
   `.vldg.corrupt` dan rantainya memangkas ke prefiks yang terverifikasi — kerusakan
   di tengah-berkas sebaliknya menolak boot dengan lantang.
2. **Peer tidak bisa menggerakkan status.** Gerbang relai berjalan sebelum perubahan
   status apa pun; setiap blok kandidat diterapkan ke proyeksi klon dan dikomit hanya
   setelah semua gerbang lolos; batch fork harus kontigu sebelum diindeks; kedalaman
   reorg ada pagarnya.
3. **Masukan wire dibatasi sebelum di-parse.** Transport mengecap dahulu (ukuran frame,
   baris, chunk, blok), hitungan diperiksa terhadap header, jenis/tag/flag tak-dikenal
   fail-closed dengan galat bernama — dikunci menyeluruh oleh drill masukan-hostil dan
   korpus fuzz.
4. **Suara dihitung per-kunci-penandatangan, bukan per-endpoint.** PASS duplikat dari
   satu kunci di dua endpoint diamati tetapi tak pernah dihitung; putusan tak bisa
   di-replay lintas tinggi (tingginya ada di dalam preimage tanda-tangan).
5. **Pertumbuhan tanpa-batas dicegah.** Mempool, tabel peer,
   tabel partisipasi dan pack, pementasan snapshot, cache — setiap akumulator dikecap
   dengan eviksi deterministik.

## 8. Build dan uji

```sh
cargo test --release
```

Workspace ter-build dari klon yang segar — KAT teks di-commit dan tidak ada bobot
model atau vektor hasil-generasi yang dibutuhkan. Crate diferensial berjalan
berdiri-sendiri: `cargo test -p f1-diff` dan, dari direktorinya sendiri,
`cargo test -p tnet-second-impl`.

Token testnet tidak punya nilai.

## Lisensi

Apache-2.0 — lihat [`LICENSE`](LICENSE).

**Jika Anda memakai kode ini**, Apache-2.0 mengizinkan Anda memakai, mengubah, dan
mendistribusikan-ulangnya — termasuk dalam produk tertutup dan komersial — tanpa
mempublikasikan perubahan Anda sendiri. Sebagai imbalannya, pertahankan atribusi
tetap terlihat: sertakan [`LICENSE`](LICENSE) bersama kode, pertahankan pemberitahuan
hak-cipta/SPDX di berkas sumber, pertahankan isi `NOTICE`, dan tandai berkas yang
Anda ubah. Anda tidak wajib mengredit VIDI di UI atau pemasaran produk Anda;
kewajiban itu menempel pada kode yang didistribusikan. Anda tidak boleh memakai nama
atau logo VIDI seolah-olah produk Anda resmi.

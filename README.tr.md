<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <strong>Türkçe</strong> · <a href="README.sv.md">Svenska</a> · <a href="README.zh.md">中文</a></p>
> çeviri, `README.md` (İngilizce kanon) ile eşitlenmiş durumda, 2026-12-12.

# vidi-node — VIDI zincirinin düğümü ve konsensus kitaplığı

Bu depo, VIDI'yi zincir yapan iki programı elinde tutar: **`tnet-core`**, kuralları tanımlayan kitaplık (geçerli bir blok nedir, ücretler ve ödüller nasıl hesaplanır, durum nasıl değişir) ve **`vidid-genesis`**, bu kuralları çalıştıran düğüm ikili dosyası — blokları kabul eder, istemcilere hizmet eder ve doğrulamanın GPU işini delege eder. Tepeden aşağı okunduğunda bu dosya, zincirin ne olduğunu ve bir tane nasıl çalıştırılacağını açıklar.

## 1. Temel kavram

VIDI, iş ispatı **gerçek bir int8 dil-modeli çıkarımı** olan adil lansmanlı bir coindir (matematik [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) içinde yaşar; madenci [`vidi-mine`](https://github.com/vidichain/vidi-mine) içinde yaşar). Bir blok şunu iddia eder: "bu GPU işi yapıldı ve tam olarak bu çıktıları üretti". Düğümün işi, her iddia için, iddia edene güvenmeden bunun doğru olup olmadığına karar vermektir:

1. **Önce ucuz katmanlar.** Yapı, yükseklikler, imzalar, ücret tarifeleri, zorluk hedefleri — GPU olmadan kontrol edilebilen her şey, pahalı herhangi bir şey başlamadan önce kontrol edilir.
2. **Pahalı katmana güvenilmez, yeniden hesaplanır.** Çıkarım, GPU üzerindeki bağımsız doğrulayıcı uç noktaları (doğrulama komitesi) tarafından yeniden çalıştırılır; bir blok, yeterince farklı uç nokta imzasıyla atfedilebilen şekilde aynı tokenlar ve özetler üzerinde PASS oyu verdiğinde kabul edilir.
3. **Her şey fail-closed.** Bir ayrıştırma hatası, bir zaman aşımı, bir kvarum kaçırma, yırtılmış bir defter kaydı — her anormallik tahmin etmek yerine yüksek sesle reddeder. Doğrulama kvarumu komite boyutunun altındaysa blok *kabul edilmez*, asla "yine de kabul edilir".

Ödüller protokole göre sabittir, bu kodun görüşüne göre değil: her blokta 70% madenciye, 30% stakerlara, 0% geliştiricilere gider — kalıcı olarak. Coinbase blok yüksekliğinden *türetilir*, blokta taşınmaz; dolayısıyla yalancı bir madencinin şişirebileceği bir şey blokta yoktur.

## 2. Bir blok nasıl doğar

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

Başarısız olabilen her ok, kapalı biçimde başarısız olur: yavaş ya da ölü bir uç nokta, uç nokta zincirinde bir sonrakine geçer; hiçbir zaman tamamlanmayan bir kvarum bloğu dürüstçe yargılanmamış bırakır (madenci yeniden dener; hiçbir şey yanlışlıkla düşülmez).

## 3. Crate'ler

| crate | tek cümlelik rol |
|---|---|
| `crates/tnet-core/` | **Kurallar.** Blok biçimi, kanonik serileştirme, coinbase bölüşümü (70/30), staking durum makinesi, zorluk yeniden-hedefleme v1/v2, yönetişim, wire kodekleri, metin KAT'ları (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **Makine.** `vidid-genesis` ikili dosyası: gossip, ikili defter (VLDG), RPC, GPU-doğrulama servisi, snapshotlar, durum kanıtları |
| `crates/f1-diff/` | **Gölge.** Bağımsız bir fark-testi defteri (durum katlamalarının daha geniş bir gölgesi + değer bir kez bile basılırsa yüksek sesle negatife giden küresel bir koruma özdeşliği); yalnızca test için, asla düğüme bağlanmaz |
| `crates/tnet-second-impl/` | **İkinci uygulama.** Durum katlamalarının hesap-başına kasten naif yeniden türetilmesi, bağımsız kurulmuştur (workspace üyesi değildir) ve `tnet-core` ile fark testleriyle çapraz kontrol edilir — tam-defter gölgesi `f1-diff` içinde yaşar |
| `crates/bench-cpu/` | CPU ölçüm düzeneği (sentez veri, zincir yok, ağ yok) |

`tnet-core`, komşu [`vidi-kernels`](https://github.com/vidichain/vidi-kernels) çalışma alanındaki `pow2-pcg64`'e bağımlıdır — geliştirme monorepunun içinde göreli bir yol, yayımlanan bağımsız depolarda tag ile sabitlenmiş bir git bağımlılığı. Bağımsız dışa aktarma bunu değiştirene kadar, bağımsız bir klon yolu bu deponun yanındaki bir `vidi-kernels` checkout'u üzerinden çözer (CI de aynısını yapar).

## 4. Doğrulamanın güven modeli (dürüst tavan)

Bir bloğun çıkarımı GPU doğrulayıcı uç noktaları tarafından yeniden hesaplanır; kabul eden düğüm, uç noktaların imzalı sonuçlarını bloğun kaydedilmiş tokenları ve logits özetiyle karşılaştırır. Kabul eden düğümün kendisi modeli yeniden çalıştırmaz. Güvenlik bu yüzden en az bir sorgulanan uç noktanın dürüstçe yeniden hesaplamasına dayanır; `committee>=2` ile kabul, N farklı uç noktanın imzalı PASS oylarını gerektirir. Uç nokta imzaları *kimin* yanıtladığını bağlar, yanıtın yeniden hesaplandığını değil — bloğun kaydedilmiş değerlerini yankılayan kötücül bir uç nokta, ona güvenen bir düğümü geçer. Kendi doğrulayıcısını çalıştıran operatörler öz-doğrulama kazanır; deploy-zamanı varsayılan tek bir uç noktadır. Bu, delege edilmiş doğrulamanın dürüst tavanıdır: yanıtlar atfedilebilir ve iş bağımsız olarak yeniden çalıştırılabilir — trustless değildir.

Bölüm referansları (şartname §N), dahili mainnet genesis şartnamesi v0.3'e (2026-11-17, yayımlanmamış) atıfta bulunur; referans verilen her anlamsal, bu depoda testlerle, KAT'larla ve sayım/parmak-izi çapalarıyla sabitlenmiştir.

## 5. Hızlı başlangıç: bir dakikada deneme düğümü

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

Banner ağ kimliğini, genesis çapasını (`anchor=7b222f342bdc5cef`) ve RPC dinleme satırını duyurur — o son satır canlılık kontrolüdür. `--selftest --mode solo`, açılış öz-testini çalıştırır (`anchor OK`) ve çıkar. Çok düğümlü bir mesh için bir ordering düğümü açın ve `--peer` ile ona akranları katın (aşağıdaki `--gossip`'a bakın) — [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) ve [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) hızlı başlangıçlarının kullandığı aynı açılış satırı. Aşağıdaki bayrak ve ortam değişkeni tabloları tam işletim yüzüdür.

## 6. Düğümü işletmek (vidid-genesis)

Açılış bayrakları (belirtilmedikçe her biri bir değer alır):

| bayrak | anlam |
|---|---|
| `--mode` | **zorunlu** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (pruned yüzü; snapshot yetiştirmesi archive/pruned katılımlarını iyileştirir) |
| `--data` | datadir (yoksa oluşturulur; WAL + defter burada yaşar) |
| `--rpc` | newline-JSON RPC dinleme adresi (varsayılan `127.0.0.1:9211`) |
| `--gossip` | gossip dinleme adresi; mevcut akranlara katılmak için `--peer <addr>`'ı yineleyin |
| `--miner-rpc` | düğümün sorguladığı GPU-doğrulama servisi uç noktası |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | doğrulayıcı uç nokta havuzu, izinli ana makineler, yükseklik-başına harita ve komite boyutu N (bir kabul, N farklı uç noktanın imzalı PASS oylarını gerektirir; varsayılan 2 — `--verify-committee 1`, hâlâ imzalı bir karar gerektirerek eski seri yolu açıkça korur) |
| `--selftest` | açılış öz-test yüzü |
| `--convert-ledger` | eski defter dönüştürme yüzü |
| `--version` / `-V` | derleme sürüm satırını yazdırır |

Ortam değişkenleri (tümü isteğe bağlı; ayarlanmamış = varsayılanlar):

| değişken | anlam |
|---|---|
| `TN_TEST_SKIP_GPU` | GPU-doğrulama yığınını yalnızca-CPU test kapısında çalıştırır (kopya tatbikatları ve CI; üretim düğümleri bunu asla ayarlamaz) |
| `TN_REPLAY_ENFORCE` | yeniden-oynatma bağlama zorlaması — `0`, **yalnız-rapor kaçış kapağıdır** (ihlaller günlüğe yazılır, reddedilmez; yeniden başlatılmış bir ağaçta test datadirini yeniden açmak için kullanın). Ayarlanmamış/başka = zorlanır: bağlamını ihlal eden bir yeniden-oynatma satırı yeniden-oynatmayı reddeder. Açılış satırı çözülen yüzü duyurur |
| `TN_EXPECT_NETWORK` | beklenen ağ kimliği — zincir farklı biriyle yanıt verirse başlamayı reddet (fail-closed) |
| `TN_VERIFY_QUIET_SECS` | doğrulayıcı uç nokta okuma zaman aşımı, saniye cinsinden (bir uç noktanın ölü sayılmasından önceki sessiz pencere; çağrı-başına toplam bir bütçe onu destekler, böylece yavaş damlayan bir uç nokta kabulü sonsuza dek tutamaz) |
| `TN_VERIFY_TOTAL_SECS` | tek bir doğrulayıcı uç nokta doğrulama çağrısı için toplam duvar-saati bütçesi (varsayılan `600`) — sessiz pencere, onun içindeki okuma-başına yüzdür; yavaş damlayan bir uç nokta kabulü toplamın ötesinde tutamaz. Değişmez değer `0` her çağrının bütçesini anında sıfırlar (test yüzü) |
| `TN_RPC_MAX_CONNS` | düğüm RPC eşzamanlı bağlantı sınırı (varsayılan 64; gossip'in kendi sınırları vardır) |
| `TN_RPC_MAX_CONNS_PER_IP` | düğüm RPC kaynak-IP-başına sınırı (varsayılan 16 — süren `hit` bağlantıları ve `tip` sorguları olan NAT arkasındaki bir hane bu ek alana ihtiyaç duyar) |
| `TN_HIT_HEARTBEAT` | varlığı, hit-heartbeat iş parçacığını etkinleştirir (verify-recompute canlılık satırı) |
| `TN_REAL_LEDGER` | denetim yüzü: bağlama ihlalleri için canlı defteri tarar, yalnız-rapor |

Datadir yerleşimi (`--data`'ya göre):

| dosya | içerik |
|---|---|
| `genesis_ledger.vldg` | ikili defter (VLDG kayıt biçimi, blok başına fsync'li) |
| `genesis_ledger.jsonl` | defterin eski line-JSON yüzü (v0.2 dönemi / denetim araçları) |
| `wal.jsonl` | write-ahead günlüğü |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | snapshot muhasebesi (parçalı snapshot parçaları `snapshot_parts/` içine düşer) |

RPC, SDK'nın konuştuğu aynı newline-JSON protokolüdür — `tip` / `acct` / `pool` / `submit` / `template` / `status` artı madenciye bakan `hit` kabul fiili; istemci gezintisi için [`vidi-sdk`](https://github.com/vidichain/vidi-sdk)'a bakın. `--help` bayrağı yoktur: bilinmeyen bir argüman adıyla yüksek sesle reddedilir (`vidid-genesis: unknown arg …`, exit 2) — yukarıdaki bayrak tablosu yetkili yüzeydir.

## 7. Fail-closed yüzler

1. **Dayanıklılık sırası dayatılmıştır, umulmaz.** Deftere ekleme, herhangi bir bellek değişiminden önce fsync yapar; mempool WAL'ı, havuz mutasyonundan önce fsync yapar; blok-başına indeks yazımı, defterden sonra fsync yapar (veri indeksten önce). Yırtılmış son defter kaydı bayt-bayt `.vldg.corrupt` içine karantinaya alınır ve zincir doğrulanmış öneke kesilir — dosya ortası bozulması buna karşılık açılışı yüksek sesle reddeder.
2. **Akranlar durumu oynatamaz.** Aktarma kapıları herhangi bir durum değişikliğinden önce çalışır; her aday blok, klonlanmış bir projeksiyona uygulanır ve her kapı geçilmeden kaydedilmez; fork demetleri indekslemeden önce bitişik olmalıdır; reorg derinliği sınırlıdır.
3. **Wire girdileri ayrıştırılmadan önce sınırlanır.** Önce taşıma sınırları (çerçeve, satır, parça, blok boyutları), sayaçlar başlıklara karşı denetlenir, bilinmeyen kind/tag/flag adlandırılmış hatalarla fail-closed düşer — düşmanca girdi tatbikatları ve fuzz korpuslarıyla kapsamlı biçimde sabitlenmiştir.
4. **Oylar uç nokta ile değil, imzalayan anahtarıyla sayılır.** Bir anahtarın iki uç noktadaki mükerrer PASS'u gözlemlenir ama asla sayılmaz; kararlar yükseklikler arasında yeniden-oynatılamaz (yükseklik imza ön-görüntüsünün içindedir).
5. **Sınırsız büyüme engellenir.** Mempool, akran tabloları, katılım ve paket tabloları, snapshot sahnelemesi, önbellekler — her biriktirici belirleyici dışlama ile sınırlıdır.

## 8. Derleme ve test

```sh
cargo test --release
```

Çalışma alanı taze bir klondan kurulur — metin KAT'ları depoya gönderilmiştir ve model ağırlıkları ya da üretilmiş vektörler gerekmez. Fark crate'leri bağımsız çalışır: `cargo test -p f1-diff` ve, kendi dizininden, `cargo test -p tnet-second-impl`.

Testnet tokenlarının değeri yoktur.

## Lisans

Apache-2.0 — bkz. [`LICENSE`](LICENSE).

**Bu kodu kullanıyorsanız**, Apache-2.0, kendi değişikliklerinizi yayımlamaksızın — kapalı kaynaklı ve ticari ürünler dahil — kullanmanıza, değiştirmenize ve yeniden dağıtmanıza izin verir. Karşılığında, atfı görünür tutun: kodun yanında [`LICENSE`](LICENSE) dosyasını gönderin, kaynak dosyalardaki telif/SPDX bildirimlerini koruyun, `NOTICE` içeriğini koruyun ve değiştirdiğiniz dosyaları işaretleyin. Ürününüzün arayüzünde veya pazarlamasında VIDI'yi anmak zorunda değilsiniz; yükümlülük dağıtılan koda bağlıdır. Ürününüz resmiymiş gibi VIDI adını veya logosunu kullanamazsınız.

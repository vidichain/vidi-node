<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <strong>日本語</strong> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> 本訳は `README.md`（英語正典）に同期しています。基準日 2026-12-12。

# vidi-node — VIDI チェーンのノードとコンセンサスライブラリ

このリポジトリは、VIDI をチェーンたらしめる 2 つのプログラムを収めています：
**`tnet-core`**、ルールを定義するライブラリ（有効なブロックとは何か、手数料と報酬
はどう計算されるか、状態はどう変化するか）、そして **`vidid-genesis`**、そのルール
を実行するノードバイナリ — ブロックを受け入れ、クライアントに応答し、検証の GPU
作業を委譲します。このファイルは、このチェーンが何であり、どう実行するかを、上から下まで
説明します。

## 1. 基本概念

VIDI はフェアローンチのコインであり、そのプルーフ・オブ・ワークは**本物の int8
言語モデル推論**です（数学は
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) に住み、マイナーは
[`vidi-mine`](https://github.com/vidichain/vidi-mine) に住みます）。ブロックは
「この GPU 作業が行われ、これらの正確な出力が生まれた」と主張します。ノードの
仕事は、主張者を信用せずに、主張の一つひとつについてそれが真かどうかを決める
ことです：

1. **安いレイヤーを先に。** 構造、高さ、署名、手数料スケジュール、難易度ターゲット
   — GPU なしで検査できるものはすべて、高価なことが始まる前に検査されます。
2. **高価なレイヤーは信頼されるのではなく再計算されます。** 推論は独立した GPU
   検証エンドポイント（検証委員会）が再実行します。十分な数の、署名で帰属できる
   別個のエンドポイントが同じ tokens と digest に PASS 票を投じてはじめて、ブロック
   は受け入れられます。
3. **すべては fail-closed です。** パース失敗、タイムアウト、定足数未達、台帳
   レコードの途切れ — あらゆる異常は推測する代わりに大声で拒否します。検証定足数
   が委員会サイズを下回れば、ブロックは受け入れられ*ず*、「まあ受け入れ」は決して
   ありません。

報酬はこのコードの意見ではなくプロトコルで固定されています：すべてのブロックの
70% はマイナーへ、30% はステーカーへ、0% は開発者へ — 永久に。coinbase はブロック
に運ばれるのではなく*ブロック高から派生*するので、嘘をつくマイナーが水増しできる
ものはブロックの中に何もありません。

## 2. ブロックはどう生まれるか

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

失敗しうるすべての矢印は fail-closed に倒れます：遅い、あるいは死んだエンドポイント
はエンドポイント連鎖を先へ進み、決して完了しない定足数はブロックを正直に未判定の
まま残します（マイナーは再試行し、誤って裁かれるものは何もありません）。

## 3. クレート構成

| クレート | 一行での役割 |
|---|---|
| `crates/tnet-core/` | **ルール。** ブロック形式、正準シリアライズ、coinbase 分配（70/30）、ステーキング状態機械、難易度リターゲット v1/v2、ガバナンス、wire コーデック、テキスト KAT（`vectors/tnet-core/`、コンパイル時 `include_str!`） |
| `crates/tnet-node/` | **マシン。** `vidid-genesis` バイナリ：gossip、バイナリ台帳（VLDG）、RPC、GPU 検証サービス、スナップショット、状態証明 |
| `crates/f1-diff/` | **影。** 独立した差分テスト台帳（状態フォールドのより広い影 + 価値が一度でも鋳造されたら大声で負になるグローバル保存恒等式）。テスト専用で、ノードには決してリンクされません |
| `crates/tnet-second-impl/` | **第二の実装。** 状態フォールドの、あえて素朴なアカウント別再導出。スタンドアロンで構築され（ワークスペースのメンバーではなく）、差分テストで `tnet-core` とクロスチェックされます — 台帳全体の影は `f1-diff` に住んでいます |
| `crates/bench-cpu/` | CPU 測定ハーネス（合成データ、チェーンなし、ネットワークなし） |

`tnet-core` は兄弟
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) ワークスペースの
`pow2-pcg64` に依存しています — 開発モノレポでは相対パス、公開後のスタンドアロン
リポジトリではタグで固定された git 依存です。 スタンドアロン export が切り替わるまでの間、スタンドアロンでクローンした場合はこのリポジトリの隣の `vidi-kernels` チェックアウトでパスを解決します（CI も同じです）。

## 4. 検証の信頼モデル（正直な上限）

ブロックの推論は GPU 検証エンドポイントが再計算し、受け入れるノードはエンドポイント
の署名付き結果を、ブロックがコミットした tokens と logits digest と比較します。
受け入れるノード自身はモデルを再実行しません。したがって安全性は、問い合わせた
エンドポイントのうち少なくとも 1 つが正直に再計算することに委ねられます。
`committee>=2` のとき、受け入れには N 個の別個のエンドポイントによる署名付き
PASS 票が必要です。エンドポイントの署名が結び付けるのは*誰が*答えたかであって、
答えが再計算されたことではありません — ブロックのコミット済み値をオウム返しする
悪意あるエンドポイントは、それを信頼するノードを通してしまいます。自分の検証器を
運用するオペレータは自己検証を得ます。デプロイ時のデフォルトは単一エンドポイント
です。これが委譲検証の正直な上限です：答えは帰属可能で、作業は独立に再実行可能
— しかし trustless ではありません。

セクション参照（spec §N）は内部メインネット・ジェネシス spec v0.3（2026-11-17、
未公開）を指します。参照されるセマンティクスはすべて、このリポジトリでテスト・
KAT・センサス/フィンガープリント・アンカーによって固定されています。

## 5. クイックスタート：1 分でスクラッチノードを

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

バナーはネットワーク ID、ジェネシスアンカー（`anchor=6eb7f8a6602e234e`）、RPC
リッスン行を告げます — 最後の行が生存確認です。`--selftest --mode solo` は起動時
セルフテスト（`anchor OK`）を実行して終了します。マルチノードのメッシュを組むには、
オーダリングノードを起動し、`--peer` でフォロワーをそこに参加させます（下記の
`--gossip` 参照）—
[`vidi-wallet`](https://github.com/vidichain/vidi-wallet) と
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk) のクイックスタートが使うのと
同じ起動行です。以下のフラグ表と環境変数表が操作面の全体です。

## 6. ノードの運用（vidid-genesis）

起動フラグ（特記なければ各フラグは値を 1 つ取ります）：

| フラグ | 意味 |
|---|---|
| `--mode` | **必須** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned`（pruned フェイス。スナップショット追い上げは archive/pruned の参加をグレードアップします） |
| `--data` | データディレクトリ（なければ作成。WAL と台帳はここに住みます） |
| `--rpc` | 改行-JSON RPC リッスンアドレス（デフォルト `127.0.0.1:9211`） |
| `--gossip` | gossip リッスンアドレス。既存ピアに参加するには `--peer <addr>` を繰り返します |
| `--miner-rpc` | ノードが問い合わせる GPU 検証サービスのエンドポイント |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | 検証エンドポイントのプール、許可ホスト、高さごとのマップ、そして委員会サイズ N（1 回の受け入れには N 個の別個エンドポイントの署名付き PASS 票が必要。デフォルト 2 — `--verify-committee 1` は旧来の逐次経路を明示的に選びますが、それでも署名付き判定は要求します） |
| `--selftest` | 起動時セルフテスト・フェイス |
| `--convert-ledger` | 旧来台帳の変換フェイス |
| `--version` / `-V` | ビルドバージョン行を表示 |

環境変数（すべて省略可。未設定 = デフォルト）：

| 変数 | 意味 |
|---|---|
| `TN_TEST_SKIP_GPU` | GPU 検証スタックを CPU のみのテストゲートで実行（レプリカ・ドリルと CI。本番ノードは決して設定しません） |
| `TN_REPLAY_ENFORCE` | リプレイ束縛の強制 — `0` は**報告のみの逃げ道**（違反は記録されるが拒否はされない。再起動したツリーでテスト用 datadir を開き直すのに使います）。未設定/その他 = 強制：束縛に違反するリプレイ行はリプレイを拒否します。起動行は解決されたフェイスを告げます |
| `TN_EXPECT_NETWORK` | 期待するネットワーク id — チェーンが別のものを返したら起動を拒否します（fail-closed） |
| `TN_VERIFY_QUIET_SECS` | 検証エンドポイントの読み取りタイムアウト（秒）（エンドポイントが死んだと判定するまでの静寂窓。呼び出しごとの総予算がそれを裏支えするので、ゆっくり滴るエンドポイントが受け入れを永久に握ることはできません） |
| `TN_VERIFY_TOTAL_SECS` | 1 回の検証エンドポイント検証呼び出しのウォールクロック総予算（デフォルト `600`）— 静寂窓はその内側にある読み取りごとのフェイスです。ゆっくり滴るエンドポイントが総予算を超えて受け入れを握り続けることはできません。文字通りの `0` は毎回の呼び出しの予算を即時に使い切ります（テストフェイス） |
| `TN_RPC_MAX_CONNS` | ノード RPC の同時接続上限（デフォルト 64。gossip には独自の制限があります） |
| `TN_RPC_MAX_CONNS_PER_IP` | ノード RPC の送信元 IP ごとの上限（デフォルト 16 — 実行中の hit 接続に tip ポーリングが重なる NAT 家庭にはこの余裕が必要です） |
| `TN_HIT_HEARTBEAT` | 存在すると hit ハートビート・スレッドが有効になります（verify-recompute の生存行） |
| `TN_REAL_LEDGER` | 監査フェイス：生の台帳を走査して束縛違反を探し、報告のみ |

datadir のレイアウト（`--data` からの相対）：

| ファイル | 内容 |
|---|---|
| `genesis_ledger.vldg` | バイナリ台帳（VLDG レコード形式、ブロックごとに fsync） |
| `genesis_ledger.jsonl` | 旧来の行-JSON 台帳フェイス（v0.2 時代 / 監査ツール用） |
| `wal.jsonl` | 先行書き込みログ（WAL） |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | スナップショットの記帳（チャンク化されたスナップショット部品は `snapshot_parts/` に置かれます） |

RPC は SDK が話すのと同じ改行-JSON プロトコルです — `tip` / `acct` / `pool` /
`submit` / `template` / `status` に、マイナー向けの `hit` 受け入れ動詞を加えたもの。
クライアントの歩き方は
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk) を参照。`--help` フラグは
ありません：未知の引数は名前を呼んで大声で拒否されます（`vidid-genesis: unknown
arg …`、終了コード 2）— 上のフラグ表が権威ある操作面です。

## 7. fail-closed の各フェイス

1. **耐久順序は強制されており、期待されているのではありません。** 台帳追記はどんな
   メモリスワップよりも先に fsync します。mempool の WAL はプール変更の前に fsync。
   ブロックごとの索引書き込みは台帳の後に fsync（データが索引に先立ちます）。途切れた
   末尾の台帳レコードはバイト単位でそのまま `.vldg.corrupt` に隔離され、チェーンは
   検証済みプレフィックスへ切り詰めます — ファイル中程の破損は代わりに起動を大声で
   拒否します。
2. **ピアは状態を動かせません。** リレーゲートはどんな状態変更よりも先に走ります。
   候補ブロックはすべてクローンした投影に適用され、すべてのゲートが通った後にのみ
   コミットされます。フォークのバッチは索引化の前に連続していなければならず、
   reorg の深さには上限があります。
3. **wire 入力はパースの前に上限を切られます。** まず輸送層が上限を設け（フレーム・
   行・チャンク・ブロックサイズ）、カウントはヘッダと突き合わせられ、未知の
   種類/タグ/フラグは名前付きエラーで fail-closed します — 敵対入力ドリルと
   ファジングコーパスで網羅的に固定されています。
4. **票はエンドポイントではなく署名者キーで数えます。** 1 つのキーが 2 つの
   エンドポイントから出した重複 PASS は観測されますが決して数えられません。判定は
   高さを越えてリプレイできません（高さは署名プレイメージの中にあります）。
5. **無制限の成長は防止されます。** mempool、ピア表、参加表と pack 表、
   スナップショット・ステージング、キャッシュ — すべてのアキュムレータには
   決定論的な追い出し付きの上限があります。

## 8. ビルドとテスト

```sh
cargo test --release
```

ワークスペースは新鮮なクローンからビルドできます — テキスト KAT はコミット済みで、
モデルの重みも生成ベクトルも必要ありません。差分クレートはスタンドアロンで実行
します：`cargo test -p f1-diff`、およびその自らのディレクトリから
`cargo test -p tnet-second-impl`。

テストネットの tokens に価値はありません。

## ライセンス

Apache-2.0 — [`LICENSE`](LICENSE) を参照。

**このコードを使う場合**、Apache-2.0 は使用・改変・再配布を許諾します — クローズド
ソースや商用製品を含み — 自分の変更を公開する必要はありません。その見返りに、帰属を
見える形で保ってください：コードに [`LICENSE`](LICENSE) を同梱し、ソースファイル内の
著作権/SPDX 表示を保持し、`NOTICE` の内容を保持し、変更したファイルを明示して
ください。製品 UI やマーケティングで VIDI をクレジットする義務はありません。義務は
配布されるコード自体に付随します。あなたの製品を公式であるかのように VIDI の名前や
ロゴを使うことはできません。

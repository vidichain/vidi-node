<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <strong>中文</strong></p>
> 本译本与 `README.md`（英文正典）同步，基线日期 2026-12-12。

# vidi-node — VIDI 链的节点与共识库

本仓库容纳让 VIDI 成为一条链的两个程序：**`tnet-core`**，定义规则的库（什么是一个
有效区块、费用与奖励如何计算、状态如何变化）；以及 **`vidid-genesis`**，运行这些
规则的节点二进制——接受区块、服务客户端、并把验证的 GPU 工作委派出去。从上到下
通读，本文件说明这条链是什么、以及如何运行一个节点。

## 1. 核心概念

VIDI 是一条公平发射的币，其工作量证明是**真实的 int8 语言模型推理**（数学住在
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) 里；矿工住在
[`vidi-mine`](https://github.com/vidichain/vidi-mine) 里）。一个区块主张
"这段 GPU 工作已经完成，并产生了这些精确输出"。节点的职责是对每一个主张判断
它是否为真——而不信任主张者：

1. **便宜的层先行。** 结构、高度、签名、费表、难度目标——一切不需要 GPU 就能检查
   的东西，都在任何昂贵的事情发生之前检查完毕。
2. **昂贵的层是重算出来的，不是被信任的。** 推理由独立的 GPU 验证端点重新运行
   （即验证委员会）；只有当足够多的、可按签名归因的不同端点对同样的 tokens 与
   digest 投出 PASS，区块才被接受。
3. **一切都是 fail-closed。** 解析失败、超时、法定票数未达、账本记录残缺——每一种
   异常都大声拒绝而不是猜。验证法定票数低于委员会规模意味着区块*不*被接受，
   绝不是"反正接受"。

奖励由协议固定，不是由这段代码的意见决定：每个区块的 70% 归矿工，30% 归质押者，
0% 归开发者——永久。coinbase *从区块高度派生*，不随区块携带，所以区块里不存在
说谎的矿工能够夸大的任何东西。

## 2. 一个区块是怎么诞生的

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

每一条可能失败的箭头都以 fail-closed 收场：一个慢的或死掉的端点会沿端点链向后
行走；永远完不成的法定票数让区块诚实地保持未判决（矿工重试；没有任何东西被
错误地判掉）。

## 3. crate 一览

| crate | 一行角色 |
|---|---|
| `crates/tnet-core/` | **规则。** 区块格式、规范序列化、coinbase 切分（70/30）、质押状态机、难度 retarget v1/v2、治理、wire 编解码器、文本 KAT（`vectors/tnet-core/`，编译期 `include_str!`） |
| `crates/tnet-node/` | **机器。** `vidid-genesis` 二进制：gossip、二进制账本（VLDG）、RPC、GPU 验证服务、快照、状态证明 |
| `crates/f1-diff/` | **影子。** 一条独立的差分测试账本（状态折叠的更宽影子 + 一条一旦铸造出任何价值就大声变负的全局守恒恒等式）；仅测试用，绝不链接进节点 |
| `crates/tnet-second-impl/` | **第二实现。** 对状态折叠的刻意朴素的逐账户重推导，独立构建（不是 workspace 成员），并通过差分测试与 `tnet-core` 交叉核对——全账本影子住在 `f1-diff` 里 |
| `crates/bench-cpu/` | CPU 测量基架（合成数据，无链，无网络） |

`tnet-core` 依赖兄弟 [`vidi-kernels`](https://github.com/vidichain/vidi-kernels)
workspace 里的 `pow2-pcg64`——在开发 monorepo 里是相对路径，在发布后的独立仓库里
是按 tag 钉死的 git 依赖。 在独立导出切换过去之前，独立克隆通过本仓旁的 `vidi-kernels` 检出来解析该路径（CI 同样如此）。

## 4. 验证的信任模型（诚实的上限）

一个区块的推理由 GPU 验证端点重算；接受节点把端点的签名结果与区块提交的 tokens
和 logits digest 相对比。接受节点本身不重新运行模型。因此安全性建立在至少一个被
查询的端点诚实重算之上；`committee>=2` 时，接受需要 N 个不同端点的签名 PASS 票。
端点签名绑定的是*谁*回答了，而不是答案被重算过——一个回显区块提交值的恶意端点
会骗过一个信任它的节点。自己运行验证器的运营者获得自验证；部署期默认是单个
端点。这就是委派验证诚实的上限：答案可归因、工作可独立重跑——但它不是
trustless 的。

章节引用（spec §N）指向内部主网创世 spec v0.3（2026-11-17，未发布）；每一个被
引用的语义都在本仓库里由测试、KAT 和普查/指纹锚钉死。

## 5. 快速上手：一分钟跑起一个临时节点

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

横幅宣告网络身份、创世锚（`anchor=7b222f342bdc5cef`）和 RPC 监听行——最后一行
就是活性检查。`--selftest --mode solo` 运行启动期自检（`anchor OK`）并退出。
要组一个多节点 mesh，先启动一个排序节点，然后用 `--peer` 让跟随节点加入它
（见下文的 `--gossip`）——这正是
[`vidi-wallet`](https://github.com/vidichain/vidi-wallet) 和
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk) 快速上手所用的同一行启动命令。
下面的旗标表与环境变量表就是完整的操作面。

## 6. 运行节点（vidid-genesis）

启动旗标（除注明外每个都取一个值）：

| 旗标 | 含义 |
|---|---|
| `--mode` | **强制** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned`（pruned 面；快照追赶会升级 archive/pruned 的加入） |
| `--data` | 数据目录（缺失则创建；WAL 与账本住在这里） |
| `--rpc` | 换行-JSON RPC 监听地址（默认 `127.0.0.1:9211`） |
| `--gossip` | gossip 监听地址；重复 `--peer <addr>` 以加入既有对等端 |
| `--miner-rpc` | 节点查询的 GPU 验证服务端点 |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | 验证端点池、允许主机、逐高度映射，以及委员会规模 N（一次接受需要 N 个不同端点的签名 PASS 票；默认 2 —— `--verify-committee 1` 显式保留旧式串行路径，仍要求一个签名判定） |
| `--selftest` | 启动期自检面 |
| `--convert-ledger` | 旧式账本转换面 |
| `--version` / `-V` | 打印构建版本行 |

环境变量（全部可选；不设 = 默认值）：

| 变量 | 含义 |
|---|---|
| `TN_TEST_SKIP_GPU` | 让 GPU 验证栈运行在仅 CPU 的测试门里（副本演练与 CI；生产节点绝不设它） |
| `TN_REPLAY_ENFORCE` | 重放绑定强制——`0` 是**只报告的逃生门**（违例被记录，不被拒绝；用它在一个重启过的构建树上重新打开测试数据目录）。不设/其他 = 强制：一条违反其绑定的重放行会拒绝重放。启动行会宣告解析出的面 |
| `TN_EXPECT_NETWORK` | 期望的网络 id——如果链回答的是另一个，拒绝启动（fail-closed） |
| `TN_VERIFY_QUIET_SECS` | 验证端点读超时（秒）（判定一个端点死掉之前的静默窗；还有一个每次调用的总预算兜底，所以缓慢滴漏的端点无法永远拖住接受） |
| `TN_VERIFY_TOTAL_SECS` | 单次验证端点验证调用的墙钟总预算（默认 `600`）——静默窗是它内部的逐次读取面；缓慢滴漏的端点无法把接受拖过总额。字面 `0` 立即把每次调用的预算耗尽（测试面） |
| `TN_RPC_MAX_CONNS` | 节点 RPC 并发连接上限（默认 64；gossip 有自己的限制） |
| `TN_RPC_MAX_CONNS_PER_IP` | 节点 RPC 每源 IP 上限（默认 16——NAT 家庭里有在途的 hit 连接加上 tip 轮询，需要这个余量） |
| `TN_HIT_HEARTBEAT` | 存在即启用 hit 心跳线程（verify-recompute 活性行） |
| `TN_REAL_LEDGER` | 审计面：扫描活账本查找绑定违例，只报告 |

数据目录布局（相对于 `--data`）：

| 文件 | 内容 |
|---|---|
| `genesis_ledger.vldg` | 二进制账本（VLDG 记录格式，逐块 fsync） |
| `genesis_ledger.jsonl` | 旧式行-JSON 账本面（v0.2 时代 / 审计工具） |
| `wal.jsonl` | 预写日志 |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | 快照记账（分块快照部件落在 `snapshot_parts/`） |

RPC 与 SDK 说的是同一个换行-JSON 协议——`tip` / `acct` / `pool` / `submit` /
`template` / `status`，外加面向矿工的 `hit` 接受动词；客户端走查见
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk)。没有 `--help` 旗标：未知
参数会被点名大声拒绝（`vidid-genesis: unknown arg …`，退出码 2）——上面的
旗标表就是权威操作面。

## 7. fail-closed 的各个面

1. **持久化顺序是被强制的，不是被指望的。** 账本追加在任何内存交换之前 fsync；
   mempool 的 WAL 在池变更之前 fsync；逐块索引写在账本之后 fsync（数据先于
   索引）。一条残缺的末尾账本记录被逐字节隔离到 `.vldg.corrupt`，链截断到
   已验证前缀——文件中段的损坏则大声拒绝启动。
2. **对等端不能移动状态。** 中继门线在任何状态变化之前运行；每个候选区块先应用
   到一个克隆投影上，只有每道门都通过之后才提交；分叉批在索引前必须连续；
   重组深度有上限。
3. **wire 输入在解析之前先被限制边界。** 传输层先封顶（帧、行、块、区块大小），
   计数对着头检查，未知的 kind/tag/flag 以具名错误 fail-closed——由敌意输入
   演练与 fuzz 语料穷举钉死。
4. **票按签名者密钥计数，不按端点。** 同一个密钥在两个端点的重复 PASS 会被观察
   但绝不计数；判定无法跨高度重放（高度在签名预像里）。
5. **无界增长被阻止。** mempool、对等端表、参与与 pack 表、快照暂存、缓存——
   每个累积器都有上限和确定性淘汰。

## 8. 构建与测试

```sh
cargo test --release
```

workspace 从全新 clone 即可构建——文本 KAT 已入库，不需要模型权重或生成的向量。
差分 crate 独立运行：`cargo test -p f1-diff`，以及在它自己的目录里
`cargo test -p tnet-second-impl`。

测试网 tokens 没有价值。

## 许可证

Apache-2.0 — 见 [`LICENSE`](LICENSE)。

**如果你使用这段代码**，Apache-2.0 允许你使用、修改并再分发它——包括闭源与商业
产品——而不必发布你自己的改动。作为回报，请保持署名可见：随代码附带
[`LICENSE`](LICENSE)，保留源文件中的版权/SPDX 声明，保留 `NOTICE` 内容，并标注
你改过的文件。你不必在产品 UI 或营销中致谢 VIDI；该义务附着于被分发的代码
本身。你不得把 VIDI 名称或标志当作你的产品是官方产品来使用。

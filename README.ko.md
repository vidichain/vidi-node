<p><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.de.md">Deutsch</a> · <a href="README.el.md">Ελληνικά</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.he.md">עברית</a> · <a href="README.hr.md">Hrvatski</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.it.md">Italiano</a> · <a href="README.ja.md">日本語</a> · <strong>한국어</strong> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.pt.md">Português</a> · <a href="README.ro.md">Română</a> · <a href="README.ru.md">Русский</a> · <a href="README.sk.md">Slovenčina</a> · <a href="README.sv.md">Svenska</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh.md">中文</a></p>
> 이 번역은 `README.md`(영어 정본)와 동기화되어 있으며, 기준일은 2026-12-12입니다.

# vidi-node — VIDI 체인의 노드 및 컨센서스 라이브러리

이 저장소는 VIDI를 체인으로 만드는 두 프로그램을 담고 있습니다: **`tnet-core`**,
규칙을 정의하는 라이브러리(유효한 블록이 무엇인가, 수수료와 보상은 어떻게 계산되는가,
상태는 어떻게 변하는가), 그리고 **`vidid-genesis`**, 그 규칙을 실행하는 노드
바이너리 — 블록을 받아들이고, 클라이언트에 응답하며, 검증의 GPU 작업을 위임합니다.
이 파일은 이 체인이 무엇이고 하나를 어떻게 운영하는지 처음부터 끝까지
설명합니다.

## 1. 핵심 개념

VIDI는 공정 발행 코인이며 그 작업 증명은 **실제 int8 언어 모델 추론**입니다(수학은
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels)에 살고, 마이너는
[`vidi-mine`](https://github.com/vidichain/vidi-mine)에 삽니다). 블록은 "이 GPU
작업이 수행되었고 이 정확한 출력들을 만들어냈다"고 주장합니다. 노드의 임무는 주장자를
신뢰하지 않고 주장 하나하나에 대해 그것이 참인지 판단하는 것입니다:

1. **값싼 층이 먼저.** 구조, 높이, 서명, 수수료 체계, 난이도 타깃 — GPU 없이 검사할
   수 있는 모든 것은 비싼 일이 벌어지기 전에 검사됩니다.
2. **비싼 층은 신뢰되지 않고 재계산됩니다.** 추론은 독립적인 GPU 검증 엔드포인트(검증
   위원회)가 재실행합니다. 서명으로 귀속되는 충분히 많은 서로 다른 엔드포인트가 같은
   tokens와 digest에 PASS 표를 던져야 비로소 블록이 받아들여집니다.
3. **모든 것은 fail-closed입니다.** 파싱 실패, 타임아웃, 정족수 미달, 찢어진 원장
   레코드 — 모든 이상은 추측하는 대신 큰 소리로 거부합니다. 검증 정족수가 위원회
   규모에 미치지 못하면 블록은 받아들여지지 *않습니다*, "어차피 받아들임"은 결코
   없습니다.

보상은 이 코드의 의견이 아니라 프로토콜로 고정됩니다: 모든 블록의 70%는 마이너에게,
30%는 스테이커에게, 0%는 개발자에게 — 영구히. coinbase는 블록에 실려 다니는 것이
아니라 *블록 높이에서 파생*되므로, 거짓말하는 마이너가 부풀릴 수 있는 것은 블록
안에 아무것도 없습니다.

## 2. 블록은 어떻게 태어나는가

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

실패할 수 있는 모든 화살표는 fail-closed로 무너집니다: 느리거나 죽은 엔드포인트는
엔드포인트 사슬을 다음으로 걸어가고, 끝내 완성되지 않는 정족수는 블록을 정직하게
미판정 상태로 남겨둡니다(마이너가 재시도하고, 잘못 판결되는 것은 하나도 없습니다).

## 3. 크레이트 구성

| 크레이트 | 한 줄 역할 |
|---|---|
| `crates/tnet-core/` | **규칙.** 블록 형식, 정준 직렬화, coinbase 분배(70/30), 스테이킹 상태 기계, 난이도 리타겟 v1/v2, 거버넌스, wire 코덱, 텍스트 KAT(`vectors/tnet-core/`, 컴파일 시점 `include_str!`) |
| `crates/tnet-node/` | **기계.** `vidid-genesis` 바이너리: gossip, 바이너리 원장(VLDG), RPC, GPU 검증 서비스, 스냅샷, 상태 증명 |
| `crates/f1-diff/` | **그림자.** 독립적인 차이 테스트 원장(상태 폴드의 더 넓은 그림자 + 가치가 한 번이라도 발행되면 큰 소리로 음수가 되는 전역 보존 항등식). 테스트 전용, 노드에 절대 링크되지 않음 |
| `crates/tnet-second-impl/` | **두 번째 구현.** 상태 폴드의 일부러 순진한 계정별 재유도. 독립적으로 빌드되고(워크스페이스 멤버가 아님) 차이 테스트로 `tnet-core`와 교차 검증됨 — 전체 원장 그림자는 `f1-diff`에 삽니다 |
| `crates/bench-cpu/` | CPU 측정 하네스(합성 데이터, 체인 없음, 네트워크 없음) |

`tnet-core`는 형제
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) 워크스페이스의
`pow2-pcg64`에 의존합니다 — 개발 모노레포에서는 상대 경로, 공개된 독립 저장소에서는
태그로 고정된 git 의존성입니다. 독립 export 가 전환하기 전까지는, 단독 클론은 이 저장소 옆의 `vidi-kernels` 체크아웃으로 경로를 해결합니다(CI도 동일).

## 4. 검증 신뢰 모델(정직한 상한)

블록의 추론은 GPU 검증 엔드포인트가 재계산하고, 받아들이는 노드는 엔드포인트의 서명된
결과를 블록이 커밋한 tokens와 logits digest와 비교합니다. 받아들이는 노드 자신은
모델을 재실행하지 않습니다. 따라서 안전은 물어본 엔드포인트 중 적어도 하나가 정직하게
재계산하는 데 기대어 있습니다. `committee>=2`일 때, 받아들이려면 N개의 서로 다른
엔드포인트의 서명된 PASS 표가 필요합니다. 엔드포인트 서명이 묶는 것은 *누가* 답했는가
이지 답이 재계산되었다는 것이 아닙니다 — 블록의 커밋된 값을 그대로 돌려주는 악의적
엔드포인트는 자기를 신뢰하는 노드를 통과시켜 버립니다. 자기 검증자를 운영하는 운영자는
자가 검증을 얻습니다. 배포 시점 기본값은 단일 엔드포인트입니다. 이것이 위임 검증의
정직한 상한입니다: 답은 귀속 가능하고 작업은 독립적으로 재실행 가능합니다 — 그러나
trustless는 아닙니다.

섹션 참조(spec §N)는 내부 메인넷 제네시스 spec v0.3(2026-11-17, 미공개)를 가리킵니다.
참조되는 모든 의미론은 이 저장소에서 테스트, KAT, 센서스/핑거프린트 앵커로 고정되어
있습니다.

## 5. 퀵스타트: 1분 만에 스크래치 노드 하나

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

배너는 네트워크 신원, 제네시스 앵커(`anchor=6eb7f8a6602e234e`), RPC 리슨 행을
알립니다 — 마지막 행이 생존 확인입니다. `--selftest --mode solo`는 부팅 시점 자가
테스트(`anchor OK`)를 실행하고 끝납니다. 멀티노드 메시를 꾸리려면 오더링 노드를
부팅하고 `--peer`로 팔로워를 거기에 참여시킵니다(아래 `--gossip` 참조) —
[`vidi-wallet`](https://github.com/vidichain/vidi-wallet)과
[`vidi-sdk`](https://github.com/vidichain/vidi-sdk) 퀵스타트가 쓰는 바로 그 부팅
행입니다. 아래의 플래그 표와 환경 변수 표가 전체 운영 면입니다.

## 6. 노드 운영(vidid-genesis)

부팅 플래그(따로 적지 않으면 각각 값을 하나 받습니다):

| 플래그 | 의미 |
|---|---|
| `--mode` | **필수** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned`(pruned 면. 스냅샷 따라잡기는 archive/pruned 참여를 업그레이드합니다) |
| `--data` | datadir(없으면 생성. WAL과 원장이 여기 삽니다) |
| `--rpc` | 줄바꿈-JSON RPC 리슨 주소(기본 `127.0.0.1:9211`) |
| `--gossip` | gossip 리슨 주소. 기존 피어에 참여하려면 `--peer <addr>`를 반복합니다 |
| `--miner-rpc` | 노드가 물어보는 GPU 검증 서비스 엔드포인트 |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | 검증 엔드포인트 풀, 허용 호스트, 높이별 매핑, 그리고 위원회 규모 N(한 번의 수용에는 N개의 서로 다른 엔드포인트의 서명된 PASS 표가 필요. 기본 2 — `--verify-committee 1`은 옛 방식의 직렬 경로를 명시적으로 유지하되 여전히 서명된 판정을 요구합니다) |
| `--selftest` | 부팅 시점 자가 테스트 면 |
| `--convert-ledger` | 옛 원장 변환 면 |
| `--version` / `-V` | 빌드 버전 행을 출력 |

환경 변수(모두 선택; 미설정 = 기본값):

| 변수 | 의미 |
|---|---|
| `TN_TEST_SKIP_GPU` | GPU 검증 스택을 CPU 전용 테스트 게이트로 실행(레플리카 드릴과 CI. 프로덕션 노드는 절대 설정하지 않음) |
| `TN_REPLAY_ENFORCE` | 재생 바인딩 강제 — `0`은 **보고 전용 탈출구**(위반은 기록되지만 거부되지 않음. 재시작한 트리에서 테스트 datadir를 다시 여는 데 사용). 미설정/그 외 = 강제: 바인딩을 위반하는 재생 행은 재생을 거부합니다. 부팅 행이 해결된 면을 알립니다 |
| `TN_EXPECT_NETWORK` | 기대하는 네트워크 id — 체인이 다른 것으로 답하면 시작을 거부합니다(fail-closed) |
| `TN_VERIFY_QUIET_SECS` | 검증 엔드포인트 읽기 타임아웃(초)(엔드포인트를 죽은 것으로 판정하기까지의 조용한 창. 호출당 총 예산이 뒤를 받치므로 느리게 흘러가는 엔드포인트가 수용을 영원히 붙잡을 수 없습니다) |
| `TN_VERIFY_TOTAL_SECS` | 검증 엔드포인트 검증 호출 1회의 벽시계 총 예산(기본 `600`) — 조용한 창은 그 안쪽의 읽기당 면입니다. 느리게 흘러가는 엔드포인트가 총 예산을 넘겨 수용을 붙잡을 수는 없습니다. 문자 그대로의 `0`은 매 호출의 예산을 즉시 소진합니다(테스트 면) |
| `TN_RPC_MAX_CONNS` | 노드 RPC 동시 연결 상한(기본 64; gossip에는 자체 제한이 있습니다) |
| `TN_RPC_MAX_CONNS_PER_IP` | 노드 RPC 소스 IP별 상한(기본 16 — 진행 중인 hit 연결에 tip 폴링까지 겹치는 NAT 가정에는 이 여유가 필요합니다) |
| `TN_HIT_HEARTBEAT` | 존재하면 hit 하트비트 스레드를 활성화합니다(verify-recompute 생존 행) |
| `TN_REAL_LEDGER` | 감사 면: 살아있는 원장을 훑어 바인딩 위반을 찾고, 보고 전용 |

datadir 레이아웃(`--data` 기준 상대):

| 파일 | 내용 |
|---|---|
| `genesis_ledger.vldg` | 바이너리 원장(VLDG 레코드 형식, 블록마다 fsync) |
| `genesis_ledger.jsonl` | 옛 줄-JSON 원장 면(v0.2 시대 / 감사 도구용) |
| `wal.jsonl` | 선기록 로그(write-ahead log) |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | 스냅샷 장부 기록(청크화된 스냅샷 조각은 `snapshot_parts/`에 놓임) |

RPC는 SDK가 쓰는 것과 같은 줄바꿈-JSON 프로토콜입니다 — `tip` / `acct` / `pool` /
`submit` / `template` / `status`에 마이너를 향한 `hit` 수용 동사를 더한 것. 클라이언트
안내는 [`vidi-sdk`](https://github.com/vidichain/vidi-sdk)를 참조. `--help` 플래그는
없습니다: 모르는 인자는 이름을 불려 큰 소리로 거부됩니다(`vidid-genesis: unknown arg
…`, 종료 코드 2) — 위의 플래그 표가 권위 있는 운영 면입니다.

## 7. fail-closed 면들

1. **내구성 순서는 강제됩니다, 바램이 아니라.** 원장 추가는 어떤 메모리 스왑보다 먼저
   fsync합니다. mempool의 WAL은 풀 변경 전에 fsync. 블록별 인덱스 쓰기는 원장 뒤에
   fsync합니다(데이터가 인덱스보다 먼저). 찢어진 마지막 원장 레코드는 바이트 그대로
   `.vldg.corrupt`로 격리되고 체인은 검증된 접두어로 잘립니다 — 파일 중간의 손상은
   대신 부팅을 큰 소리로 거부합니다.
2. **피어는 상태를 움직일 수 없습니다.** 릴레이 게이트는 어떤 상태 변경보다 먼저
   돕니다. 모든 후보 블록은 복제된 투영에 적용되고 모든 게이트가 통과한 뒤에만
   커밋됩니다. 포크 배치는 인덱싱 전에 연속이어야 하고, reorg 깊이에는 상한이
   있습니다.
3. **wire 입력은 파싱되기 전에 한계가 정해집니다.** 전송이 먼저 상한을 두고(프레임,
   줄, 청크, 블록 크기), 개수는 헤더와 대조되고, 모르는 종류/태그/플래그는 이름 붙은
   오류로 fail-closed합니다 — 적대 입력 드릴과 퍼징 코퍼스로 빠짐없이 고정되어
   있습니다.
4. **표는 엔드포인트가 아니라 서명자 키로 셉니다.** 한 키가 두 엔드포인트에서 낸
   중복 PASS는 관찰되지만 절대 셈해지지 않습니다. 판정은 높이를 넘어 재생되지
   않습니다(높이가 서명 프리이미지 안에 있습니다).
5. **무한 성장은 방지됩니다.** mempool, 피어 표, 참여 표와 pack 표, 스냅샷
   스테이징, 캐시 — 모든 누적기에는 결정론적 축출을 갖춘 상한이 있습니다.

## 8. 빌드와 테스트

```sh
cargo test --release
```

워크스페이스는 새로 받은 클론에서 바로 빌드됩니다 — 텍스트 KAT는 커밋되어 있고 모델
가중치나 생성 벡터가 필요 없습니다. 차이 크레이트는 독립적으로 돕니다: `cargo test
-p f1-diff`, 그리고 그 자신의 디렉터리에서 `cargo test -p tnet-second-impl`.

테스트넷 tokens에는 가치가 없습니다.

## 라이선스

Apache-2.0 — [`LICENSE`](LICENSE) 참조.

**이 코드를 사용한다면**, Apache-2.0은 사용·수정·재배포를 허용합니다 — 클로즈드
소스 및 상용 제품 포함 — 자신의 변경을 공개하지 않고도. 그 대가로 귀속을 보이는
상태로 유지하십시오: 코드에 [`LICENSE`](LICENSE)를 함께 실고, 소스 파일의
저작권/SPDX 표기를 유지하며, `NOTICE` 내용을 유지하고, 수정한 파일을 표시합니다.
제품 UI나 마케팅에서 VIDI를 크레딧할 필요는 없습니다. 의무는 배포되는 코드 자체에
붙습니다. 자신의 제품이 공식인 것처럼 VIDI 이름이나 로고를 사용할 수는 없습니다.

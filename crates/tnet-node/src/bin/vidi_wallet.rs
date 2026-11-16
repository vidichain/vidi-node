//! vidi-wallet — 测试网 v0.1 钱包 CLI（密钥/地址/余额/lock/unlock）。
//!
//! 用法:
//!   vidi-wallet keygen <key文件>            生成密钥（存在则拒绝覆盖）
//!   vidi-wallet show <key文件>              地址与公钥指纹
//!   vidi-wallet balance <key文件> <节点>    余额（余额/锁定/解锁中/pool 读数）
//!   vidi-wallet lock <key文件> <节点> <tVIDI>
//!   vidi-wallet unlock <key文件> <节点> <tVIDI>

use std::io::{BufRead, BufReader, Write};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("用法: vidi-wallet <keygen|show|balance|lock|unlock> <key文件> [节点] [tVIDI]");
        std::process::exit(2);
    }
    let key_file = Path::new(&args[1]);
    let cmd = args[0].as_str();
    match cmd {
        "keygen" => {
            if key_file.exists() {
                eprintln!("密钥文件已存在，拒绝覆盖: {}", key_file.display());
                std::process::exit(1);
            }
            let sk = tnet_core::keys::seed_random();
            tnet_core::keys::bytes_save(key_file, &sk).expect("写密钥失败");
            let (addr, pk) = tnet_core::keys::addr_of_sk(&sk).unwrap();
            println!("地址: {addr}");
            println!("公钥指纹: sha256(pk)={}", {
                use sha2::Digest as _;
                let h = sha2::Sha256::digest(&pk);
                h.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()
            });
            println!("密钥已写入: {}（4032B，妥善保管）", key_file.display());
        }
        "show" => {
            let sk = tnet_core::keys::sk_load(key_file).expect("读密钥失败");
            let (addr, pk) = tnet_core::keys::addr_of_sk(&sk).unwrap();
            println!("地址: {addr}");
            println!("公钥指纹: sha256(pk)={}", {
                use sha2::Digest as _;
                let h = sha2::Sha256::digest(&pk);
                h.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()
            });
        }
        _ => {
            if args.len() < 3 {
                eprintln!("缺节点地址参数");
                std::process::exit(2);
            }
            let node = args[2].clone();
            let sk = tnet_core::keys::sk_load(key_file).expect("读密钥失败");
            let (addr, pk) = tnet_core::keys::addr_of_sk(&sk).unwrap();
            let resp: serde_json::Value = rpc(&node, serde_json::json!({"tip": null}));
            let tip = resp["tipr"]["height"].as_u64().unwrap_or(0);
            match cmd {
                "balance" => {
                    println!("tip={tip}");
                    println!("注意: v0.1 节点暂未提供按地址余额查询 RPC——");
                    println!("地址: {addr}");
                    println!("（余额核对 = 账本重放 StakeState，节点启动日志可见 pool/balances 计数）");
                }
                "lock" | "unlock" => {
                    let tvidi: f64 = args.get(3).and_then(|x| x.parse().ok()).unwrap_or_else(|| {
                        eprintln!("缺 tVIDI 数量");
                        std::process::exit(2);
                    });
                    let amount = (tvidi * 1e9) as u64;
                    let mut tx = tnet_core::tx::Tx {
                        kind: if cmd == "lock" {
                            tnet_core::tx::TxKind::Lock
                        } else {
                            tnet_core::tx::TxKind::Unlock
                        },
                        from: tnet_core::tx::hex(&pk),
                        amount,
                        nonce: u64::MAX, // 由节点 mempool 投影确定；此处先探 mempool 同地址条数
                        sig: String::new(),
                    };
                    // nonce = 当前 mempool 中该地址待决条数 + 0（链上 nonce 由节点投影校验）
                    let pool: serde_json::Value =
                        rpc(&node, serde_json::json!({"pool": null}));
                    let pending = pool["poolr"]["txs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter(|t| t["from"] == tx.from)
                                .count() as u64
                        })
                        .unwrap_or(0);
                    tx.nonce = pending;
                    let sig = tnet_core::keys::sign(&sk, &tnet_core::tx::canonical_preimage(&tx).as_bytes()).unwrap();
                    tx.sig = tnet_core::tx::hex(&sig);
                    let resp: serde_json::Value =
                        rpc(&node, serde_json::json!({"tx": {"t": tx}}));
                    let ok = resp["txr"]["ok"].as_bool().unwrap_or(false);
                    let err = resp["txr"]["err"].as_str().unwrap_or("");
                    println!(
                        "{}: {} {} tVIDI ({}){}",
                        if ok { "已接受" } else { "被拒绝" },
                        cmd,
                        tvidi,
                        tnet_core::tx::tx_id(&tx)[..16].to_string(),
                        if err.is_empty() { String::new() } else { format!(" err={err}") }
                    );
                }
                _ => {
                    eprintln!("未知命令 {cmd}");
                    std::process::exit(2);
                }
            }
            let _ = tip;
        }
    }
}

fn rpc(node: &str, msg: serde_json::Value) -> serde_json::Value {
    let s = std::net::TcpStream::connect(node).expect("连接节点失败");
    s.set_read_timeout(Some(std::time::Duration::from_secs(8))).unwrap();
    let mut w = &s;
    w.write_all(format!("{}\n", msg).as_bytes()).unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

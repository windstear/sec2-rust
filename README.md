# sec2-rust

Espressif ESP-IDF `wifi_provisioning` SEC2 patch 1 客户端，使用 Rust 实现并编译为 `wasm32-unknown-unknown`，供微信小程序或其他 JavaScript/WASM 宿主完成 BLE Wi-Fi 配网。BLE 发现、GATT 读写和平台权限由宿主负责；微信小程序接入可使用 [`wx-wifi-prov`](../wx-wifi-prov)。

## 背景与设计

微信小程序提供 BLE 能力，但 SRP6a 和大数运算更适合放在可独立测试的协议核心中。这里用 Rust 实现 ESP-IDF SEC2 客户端，再编译为 WASM，供 JavaScript 宿主调用。下游只需锁定已构建的 WASM 及摘要，不需要 Rust 源码或 Cargo 环境。

协议状态机、protobuf 消息和加密通道与 BLE 传输分离：协议层处理 SEC2；宿主负责完整帧的发送和响应读取。平台 API 不进入密码学核心，协议互操作可由固定测试向量单独验证。

每个设备连接使用独立客户端状态，握手随机数由系统 CSPRNG 提供；帧顺序和 GCM 计数器均需通过校验。发生传输异常时丢弃会话，不重放旧帧。WASM 通过固定大小共享缓冲区交换数据，并在构建时生成 ABI、协议版本、文件大小和 SHA-256 清单，便于下游固定与核验。

## 能力范围

- SEC2 安全握手：SRP6a、NG_3072、SHA-512。
- AES-256-GCM 加密通道和单调计数器校验。
- ESP-IDF `prov-session`、`prov-scan`、`prov-config` 协议消息。
- 全信道 Wi-Fi 扫描请求，覆盖 2.4 GHz 和支持的 5 GHz 信道。
- Wi-Fi 配置下发、联网状态查询和结果解析。
- 固定 WASM ABI，宿主通过共享缓冲区交换数据。

支持 ESP-IDF SEC2 security version 2、patch version 1；不兼容 SEC1、BluFi 或 SoftAP 配网协议。

## 目录

```text
src/lib.rs       SEC2 客户端和协议编码
src/wasm.rs      WASM ABI、扫描和配置操作
proto/           ESP-IDF protobuf 定义
src/group.hex    NG_3072 公共组
examples/js/     JavaScript 宿主调用封装
scripts/         测试、WASM 校验和版本发布脚本
tests/           Rust 互操作测试
fixture.json     固定协议测试帧
```

## 环境要求

- Rust stable，edition 2024。
- `wasm32-unknown-unknown` target。
- Binaryen `wasm-opt`。
- WABT `wasm-validate`。
- Node.js/npm（WASM 校验、微信模拟传输测试和 release manifest）。
- `vector.py` 需要 `IDF_PATH` 指向 ESP-IDF 5.5.1，并使用其 Python 环境。

## 构建

```bash
rustup target add wasm32-unknown-unknown
npm ci
npm run build
```

`npm run build` 会编译 Rust release、降级 WASM 指令、运行 Rust/WASM/协议帧/模拟微信 BLE 测试，并生成 `dist/<version>/esp_prov.wasm` 和 `manifest.json`。

单独运行完整测试：

```bash
npm test
```

manifest 包含版本、ABI、SEC2 版本、文件大小和 SHA-256。下游项目应锁定并校验 manifest，而非从相邻源码路径构建。

## WASM ABI

模块不依赖外部 WASM import，导出：

```rust
pub extern "C" fn buffer() -> *mut u8
pub extern "C" fn run(op: u32, len: usize) -> i32
```

- 共享缓冲区：4096 字节。
- 输入和输出均使用 `buffer()` 返回的内存。
- `run` 返回输出字节数；负数表示操作失败。
- 宿主读取结果后应立即复制，并清零共享缓冲区中的敏感数据。
- 每次 BLE 配网会话创建独立 WASM 实例；不要跨设备复用 SEC2 会话状态。

| 操作码 | 含义 |
|---:|---|
| 0 | 重置客户端 |
| 1 | 生成 SEC2 首次握手请求 |
| 2 | 处理设备握手响应 |
| 3 | 完成客户端证明 |
| 10 / 11 | 开始扫描并处理响应 |
| 12 / 13 | 查询扫描状态 |
| 14 / 15 | 获取扫描结果 |
| 20 / 21 | 查询联网状态 |
| 22 / 23 | 设置 Wi-Fi 配置 |
| 24 / 25 | 应用配置 |

## 协议约束

- 每个 `prov-session`、`prov-scan`、`prov-config` 消息必须作为完整逻辑消息传输。
- 不能把多次普通 GATT Write 随意拼成一个 protocomm 长消息。
- 需要 32 字节操作系统 CSPRNG 随机数启动会话。
- SEC2 会话失败、传输错误或计数器错误时应丢弃当前会话，不能重放帧。
- 设备端必须启用 `network_provisioning`、BLE、Wi-Fi 和 SEC2 patch 1。

## 版本化产物

下游 SDK 只依赖版本化二进制：

```text
dist/0.1.0/esp_prov.wasm
dist/0.1.0/manifest.json
```

新二进制递增版本并保留旧版本目录，使下游可以按 SHA-256 固定产物。不通过 Rust 源码、软连接或运行时下载方式引入依赖。

`0.1.0` 的预编译产物可从 [Releases](https://github.com/windstear/sec2-rust/releases/tag/v0.1.0) 下载，也可用 `npm run build` 从源码生成。

## 安全说明

协议客户端负责密码学流程，不负责设备身份生命周期。测试向量中的用户名、PoP、salt、verifier 和 Wi-Fi 数据均为开发数据，不能用于量产。生产系统应使用一机一密、受控凭证生成和安全日志策略。

发布源码前应审查 `group.hex`、测试 fixture、日志和构建产物，确保没有放入真实设备凭证。

## 许可证

Apache License 2.0，见仓库根目录 `LICENSE`。

# RFW 防火墙

基于 eBPF/XDP 的高性能全状态防火墙 - 支持实时 API 配置、应用协议识别 (DPI)、GeoIP 自动化过滤。

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#-许可证)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org)

## 🚀 核心特性

- ⚡ **实时 API 配置** - 规则修改通过 eBPF Maps 即时下发，无需重启（对新连接立即生效，见下方说明）。
- 🔍 **应用协议识别 (DPI)** - 深度包检测支持识别 **HTTP**、**TLS**、**SOCKS4/5**、**SSH**、**OpenVPN**、**WireGuard**、**QUIC** 以及 **FET** (全加密流量)。
- 🔄 **连接状态跟踪 (Action Caching)** - 仅在连接建立初期进行深度检测，识别后自动缓存动作 (BLOCK/PASS)，后续包极速转发。
- 🌍 **自动 GeoIP 下载** - 规则中指定国家代码，系统自动获取最新 IP 段并加载至内核 LPM Trie。
- 🚀 **极高性能** - 基于 eBPF/XDP (入站) 和 TC (出站) 技术，核心路径采用无循环设计与硬件加速指令。
- 🦀 **安全可靠** - 使用 Rust 编写用户态管理程序，确保内存安全。

---

## 🛠 快速开始

### 1. 构建

项目使用 `cargo` 进行管理，配套自动化构建脚本：

```bash
# 编译 release 版本（默认 aarch64，可指定 x86_64）
./build.sh            # aarch64-unknown-linux-musl
./build.sh x86_64     # x86_64-unknown-linux-musl
```

产物位于 `target/<target>/release/rfw`。构建需要 nightly 工具链与 `bpf-linker`（`build.sh` 会自动检查/安装）。

### 2. 运行

```bash
# 需要 root 权限以加载 eBPF 程序
sudo ./rfw --iface eth0 --api-addr 0.0.0.0:8080
```

| 参数             | 默认值          | 说明                              |
|----------------|--------------|---------------------------------|
| `-i, --iface`  | eth0         | 要监听的网络接口                        |
| `--api-addr`   | 0.0.0.0:8080 | REST API 及 Web 管理页面地址           |
| `--xdp-mode`   | auto         | XDP 模式 (auto, skb, drv, hw)     |
| `--rules-file` | rfw.json     | 规则持久化文件路径，启动时自动加载               |
| `--geoip-dir`  | geoip        | GeoIP 缓存目录（启动时清空并重新下载）           |

启动后可通过浏览器访问 `http://<api-addr>/` 打开内置的 Web 管理页面。

> ⚠️ API 目前没有鉴权，且启用了宽松的 CORS。请勿将 API 端口暴露在公网，建议使用 `--api-addr 127.0.0.1:8080`。

---

## 📚 核心概念

### 支持的协议 (`protocol`)

| 协议            | L4      | 说明                                                         |
|---------------|---------|------------------------------------------------------------|
| `tcp` / `udp` | -       | 基础 L4 协议过滤                                                 |
| `http`        | TCP     | 识别 HTTP 请求方法 (GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH/CONNECT) |
| `tls`         | TCP     | 识别 TLS 记录头 (ContentType 0x16/0x17 + 版本 0x03xx)              |
| `socks`       | TCP     | 识别 SOCKS4/SOCKS4a/SOCKS5 握手（兼容旧值 `socks5`）                 |
| `ssh`         | TCP     | 识别 SSH 标识串 `SSH-`（常用于 `ssh -D` 隧道代理）                       |
| `openvpn`     | TCP/UDP | 识别 OpenVPN 控制通道 HARD_RESET 握手包                              |
| `fet`         | TCP     | Fully Encrypted Traffic，基于字节 popcount 熵值识别高熵加密流量            |
| `wireguard`   | UDP     | 识别 WireGuard 握手包 (定长 148/92 字节)                             |
| `quic`        | UDP     | 识别 QUIC/HTTP-3 长头部首包 (v1/v2/draft/Google QUIC)              |
| `all`         | -       | 匹配所有协议                                                     |

> **注意**:
> - 应用层协议识别 (DPI) 仅在入口 (`in`) 方向生效。出口 (`out`) 方向的规则仅支持 `tcp`、`udp` 和 `all`。
> - 端口匹配：入站规则匹配**本地端口**，出站规则匹配**远端端口**。`port_start` 与 `port_end` 均为 0（省略 `port_end` 时默认等于 `port_start`）表示所有端口。
> - 目前仅处理 IPv4 流量，IPv6 流量会被直接放行。

### 性能优化：连接跟踪与动作缓存

RFW 不仅仅是一个简单的过滤器，它还是一个高性能的状态防火墙：
1. **DPI 延迟执行**：仅在检测到第一个带有数据载荷 (Payload) 的包时运行深度识别逻辑。
2. **动作缓存**：一旦判定了连接的动作（封禁或放行），结果将存入内核 LRU Map。该连接后续的所有数据包将直接走 **Fast Path**，跳过所有规则检查。
   > 因此规则的新增/删除只对**新连接**立即生效；已被缓存的连接会沿用原动作，直到其条目被 LRU 淘汰。
3. **硬件加速**：FET 识别采用 64 位无循环采样，利用 CPU 原生 `POPCNT` 指令计算熵值。

---

## 📡 API 详解

完整接口定义见 [RFW_OPENAPI.yaml](./RFW_OPENAPI.yaml)。规则变更会自动持久化到 `--rules-file` 指定的文件。

### 1. 获取系统状态
`GET /api/status`

```json
{ "iface": "eth0", "api_version": "0.1.9", "rule_count": 2 }
```

### 2. 创建规则
`POST /api/rules`

**请求体示例 (封禁来自海外的 FET 加密流量)：**
```json
{
  "priority": 100,
  "direction": "in",
  "protocol": "fet",
  "port_start": 0,
  "ip_type": "geoip",
  "countries": ["US", "JP", "SG"],
  "action": "block"
}
```

**请求体示例 (仅允许特定 IP 访问 80 端口的 HTTP 协议)：**
```json
{
  "priority": 200,
  "direction": "in",
  "protocol": "http",
  "port_start": 80,
  "ip_type": "cidr",
  "ip": "1.2.3.0/24",
  "action": "pass"
}
```

### 3. 列出规则
`GET /api/rules`

### 4. 删除规则
`DELETE /api/rules/{id}`

---

## 📈 性能参考

- **匹配速度**: 连接建立后，单包处理延迟低于 500 纳秒。
- **并发能力**: 默认支持 16,384 个并发连接跟踪（可调）。
- **规则限制**: 支持最多 64 条全局/精细化规则线性加速。

---

## 🛡 安全说明

- 运行此程序需要 **Root** 权限。
- 建议在 Linux 内核 5.15 或更高版本上运行以获得最佳兼容性（支持更长的指令路径和更先进的验证器分析）。

---

## 📝 许可证

- 用户态程序及公共库 (`rfw`、`rfw-common`)：[MIT](./LICENSE-MIT) 或 [Apache-2.0](./LICENSE-APACHE) 双许可，任选其一。
- eBPF 内核程序 (`rfw-ebpf`)：MIT 或 [GPL-2.0](./LICENSE-GPL2) 双许可（内核要求 eBPF 程序声明 GPL 兼容许可证）。

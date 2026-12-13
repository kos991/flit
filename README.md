# Flit

Flit 是一个基于 eBPF 的 Linux 透明网关，提供策略分流、DNS 管理和 Web 控制台。

Flit 以 Honk 的规则、出站、分组及双栈接管行为为兼容基线。OxiDNS 负责应答，转发核心消费同一轮解析产生的域名和地址。内核优化按运行环境启用，并通过相同的流量用例核对行为。

| 目录 | 用途 |
| --- | --- |
| `flit/` | Rust CLI、系统部署控制面、SSR 回退页，并嵌入 `flit/webui/dist/` |
| `flit-core/` | 接入 Honk 库的 eBPF 转发路径，提供 Debian 13 兼容构建和 Linux 7.x 实验功能 |
| `crates/` | Flit 共享 Rust crate（`flit-auth`、`flit-config`） |
| `honk-core/` | Flit 复用的 Rust 配置、协议、订阅与路由库，目录沿用上游名称 |
| `honk-panel/` | Vue 3 管理面板源码，构建产物同步至 `flit/webui/dist/` 后嵌入 `flit` |

## 本地验证

在仓库根目录执行以下命令（需要 Linux Rust 工具链与 Node.js / npm）：

```sh
cargo test --locked --manifest-path crates/flit-auth/Cargo.toml
cargo test --locked --manifest-path crates/flit-config/Cargo.toml
cargo test --locked --manifest-path flit/Cargo.toml
cargo test --locked --manifest-path flit-core/Cargo.toml --no-default-features
(cd honk-panel && npm ci && npm test && npm run build)
```

重新构建前端后，将 `honk-panel/dist/` 全量同步覆盖到 `flit/webui/dist/`，使 `flit` 在编译期嵌入最新静态资源。

## 构建与发布

推送分支会触发 [flit-ci.yml](.github/workflows/flit-ci.yml) 执行 Rust `clippy`、单元测试和 Vue 面板单元测试；候选包与自解压安装程序可通过 [flit-candidate.yml](.github/workflows/flit-candidate.yml) 手动触发构建（Linux amd64 / arm64）。

系统包使用 `flit-gateway`，服务单元使用 `flit-core`、`flit-panel` 和 `flit-oxidns`。

## Rust 面板

用 `cargo build --locked --release --manifest-path flit/Cargo.toml` 构建 `flit`。在 Linux 上用 `flit admin init <username>` 交互式初始化新管理员，也可用 `flit admin import <旧数据库快照>` 迁入现有账号。转发核心的控制 API 启动后，可用 `flit panel 127.0.0.1:8080` 本机验证。[面板 unit](flit/systemd/flit-panel.service) 默认监听 HTTP 80。

Rust 面板包括登录、节点和订阅、运行与活动连接、分流追踪、配置校验与备份恢复、DNS 管理、日志和网络设置。按 [切换计划](FLIT-CUTOVER-PLAN.md) 核对现网行为并完成验收。

为 `flit-panel.service` 提供 `panel.crt` 和 `panel.key` 两项 systemd 凭据时，面板默认在 HTTPS 443 提供管理入口。此时 HTTP 80 只在回环地址提供本地就绪检查。证书应由客户端信任，并覆盖面板的访问地址。以下配置可写入服务的 drop-in。

```ini
[Service]
LoadCredential=panel.crt:/etc/flit/tls/panel.crt
LoadCredential=panel.key:/etc/flit/tls/panel.key
```

## Honk 与 OxiDNS 的接入

使用 Honk 数据面时，让 OxiDNS 监听 53，并把 OxiDNS 的解析结果经 HTTP `POST /projection` 发到 `127.0.0.1:9526`。Honk 的 `global.external_dns_projection_listen` 启用该接口。Honk 可把端口 53 的透明 DNS 请求转给本机 OxiDNS 上游，能明确发到 OxiDNS 的查询也可通过有序的 `direct(must)` 规则交给它。OxiDNS 继续负责查询的上游选择、缓存和应答。

```dae
global {
    external_dns_projection_listen: '127.0.0.1:9526'
}
dns {
    upstream {
        oxidns: 'udp://127.0.0.1:53'
    }
    routing {
        request {
            fallback: oxidns
        }
    }
}
```

## 直连域名配置

`flit-core` 不内置运营者的私有节点域名。需要始终按直连处理（匹配该域名及其所有子域）的条目通过环境变量提供：

```sh
FLIT_DIRECT_SUFFIXES=node.example.com,example.org
```

可在 `flit-core.service` 的 drop-in 中设置 `Environment=FLIT_DIRECT_SUFFIXES=...`。未设置时只保留公开的 `push.apple.com` 直连后缀。

## Debian 安装包

在 Debian 构建环境用 `cargo build --locked --release --manifest-path flit-core/Cargo.toml --no-default-features` 构建适用于 Debian 13 的配置。构建需要 Linux BTF、bpftool、Clang、libbpf 和 liburing。Linux 7 系的 BPF qdisc 通过 `bpf-qdisc` 特性构建。

将 Linux 构建的 `flit`、`flit-core` 与相同架构的 `oxidns`，以及 `geoip.dat`、`geosite.dat` 放入候选包资源目录。执行 `flit package <版本> <amd64|arm64> <资源目录> <输出.deb>` 生成 Debian 包，再执行 `flit wrap <Linux-flit> <输出.deb> <安装程序>` 生成自带 Debian 包的安装程序。

一键安装使用 `sudo ./flit-gateway-install install <LAN网卡> <网关IPv4> <配置目录> <管理员>`。部署配置目录提供 `config.dae`、它引用的 `config.d/` 文件以及 `oxidns.yaml`。安装程序会校验并安装包，验证配置和网卡，再初始化管理员和启动服务。

也可用 `sudo apt install ./flit-gateway_版本_amd64.deb` 安装文件，然后用 `flit setup` 接通网关。使用一键安装程序部署的版本可通过 `flit upgrade apply <候选.deb> <SHA-256>` 更新，启动检查失败时自动重装保留的上一版本。

## 丢包恢复与双向整形

在 `config.dae` 所在目录放置内容为 `de-gwd` 的 `link-profile` 文件，可启用代理 TCP 的独立连接策略。`flit setup` 可以随配置目录导入该文件，核心启动时读取。该策略根据当前平台能力为代理出站 TCP 选择 BBR，设置 `TCP_USER_TIMEOUT` 为 30 秒、`TCP_NOTSENT_LOWAT` 为 128 KiB，并跳过 VMess/VLESS 的额外 TCP 复用和相应预热。UDP/XUDP 继续采用节点配置。健康探测在每轮结束后等 8 秒再开始下一轮。主节点连续两次应用层探测失败时，备节点还需通过应用层探测才能接管新连接，旧节点上已建立的 TCP 连接可继续传输。缺少该文件或内容为 `configured` 时采用节点原有配置。修改该文件需要重启核心。

`flit qos <配置.yaml>` 在指定的 WAN 接口装配上行 CAKE，并经独立 IFB 给下行做 CAKE 整形。程序前台运行，收到 `SIGINT` 或 `SIGTERM` 时清理自己创建的对象。接口已有显式根队列或 ingress/clsact 时，程序会报错并保留该配置。设备名和两向带宽由配置指定，单位为 kbit/s。

```yaml
interface: ens33
upload_kbit: 20000
download_kbit: 100000
```

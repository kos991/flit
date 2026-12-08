# Flit

Flit 是一个基于 eBPF 的 Linux 透明网关，提供策略分流、DNS 管理和 Web 控制台。

| 目录 | 用途 |
| --- | --- |
| `core7/` | 面向 Linux 7.x 的 eBPF 转发核心 |
| `honk-core/` | 网关核心、协议实现和 core7 使用的 Rust 依赖 |
| `honkd/` | Go 控制服务、OxiDNS 管理、内嵌面板和安装器 |
| `honk-panel/` | Vue 3 管理面板 |

## 本地验证

在仓库根目录执行以下命令，需要 Go、Node.js 和 npm。

```sh
(cd honkd && go test ./...)
(cd honk-panel && npm ci && npm test && npm run build)
```

## 构建与发布

推送到 `main` 会触发 GitHub Actions 构建。现有流水线为 Linux amd64 和 arm64
编译 `honk-core` 并打包 `honkd`，发布标签沿用 `honk-gateway-v*`。
`core7` 源码随仓库提供，目前需在 Linux 环境单独构建。

控制面和安装器的使用说明见 [honkd README](honkd/README.md)。

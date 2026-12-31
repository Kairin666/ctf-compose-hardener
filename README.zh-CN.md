<p align="center">
  <img src="assets/banner.svg" alt="ctf-compose-hardener" width="100%">
</p>

# ctf-compose-hardener（简体中文文档）

面向 CTF 与安全靶场 `docker-compose.yml` 的零依赖安全预检器、**A–F 姿态评分**、**SARIF 2.1.0 导出**、**GitHub Action** 与加固覆盖层生成器。

[English README](README.md) · [路线图](ROADMAP.md) · [贡献指南](CONTRIBUTING.md)

## 核心能力

- 完整覆盖 **`CH001–CH020` 共 20 条容器隔离规则**（特权模式、宿主命名空间、`docker.sock`、非回环端口、`read_only`、`cap_drop/cap_add`、`unconfined`、`tmpfs`、`devices`、`userns_mode`、硬编码密钥、未固定镜像、健康检查等）
- **0–100 安全评分与 A–F 等级**，支持 JSON 忽略基线（`.compose-harden-ignore.json`）
- 原生支持 `text` / `json` / `sarif` / `github` 四种输出格式，直接接入 GitHub Actions / Code Scanning
- 一键生成非破坏性加固覆盖层 `docker-compose.hardened.yml`

```bash
pip install -e .
compose-harden scan examples/insecure-compose.yml
compose-harden overlay examples/insecure-compose.yml --out docker-compose.hardened.yml
```

## 开源许可

MIT

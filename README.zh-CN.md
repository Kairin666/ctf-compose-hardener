# ctf-compose-hardener（中文文档）

面向 CTF 与安全靶场 `docker-compose.yml` 的零依赖安全预检、SARIF 导出与加固覆盖层生成工具。

[English README](README.md)

```bash
pip install -e .
compose-harden scan examples/insecure-compose.yml
compose-harden overlay examples/insecure-compose.yml --out docker-compose.hardened.yml
```

覆盖 12 项容器隔离规则（`CH001–CH012`）：特权模式、宿主命名空间、`docker.sock` 挂载、非回环端口暴露、`read_only`、`cap_drop: [ALL]`、`no-new-privileges`、内存与 PID 限制、非 root 运行、硬编码敏感环境变量与未固定镜像标签。

## 开源许可

MIT

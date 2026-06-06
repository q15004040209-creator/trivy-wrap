# trivy-wrap

> 🔍 安全漏洞扫描工具封装 — 容器 / Kubernetes / 代码库 / 云安全 Go 工具

[![Star](https://img.shields.io/github/stars/aquasecurity/trivy?style=flat-square&logo=github)](https://github.com/aquasecurity/trivy)
[![Trivy](https://img.shields.io/badge/Trivy-v0.56+-blue?style=flat-square)](https://github.com/aquasecurity/trivy)
[![License](https://img.shields.io/github/license/q15004040209-creator/trivy-wrap?style=flat-square)](LICENSE)

[English](#english) | [中文](#中文)

---

## 🔎 What is trivy-wrap?

`trivy-wrap` is a lightweight Python/Shell wrapper around [Trivy](https://github.com/aquasecurity/trivy) — a comprehensive and versatile open-source security scanner.

### ✨ Features

- **容器镜像扫描** — 扫描容器镜像中的漏洞 (CVEs)
- **文件系统扫描** — 扫描本地项目目录中的安全问题
- **Kubernetes 安全** — 扫描集群配置与运行状态
- **IaC 扫描** — 检测 Terraform、Kubernetes YAML 等基础设施配置错误
- **敏感信息检测** — 扫描代码中的密钥、Token、密码等敏感数据
- **SBOM 生成** — 生成软件物料清单 (Software Bill of Materials)
- **多语言支持** — Python, Go, Java, Node.js, .NET, Ruby 等

### 📊 Supported Scanners

| Scanner | Description |
|---------|-------------|
| `vuln` | Known vulnerabilities (CVEs) |
| `misconfig` | IaC misconfigurations |
| `secret` | Sensitive information & secrets |
| `license` | Software license compliance |
| `sbom` | Software Bill of Materials |

### 🎯 Supported Targets

| Target | Description |
|--------|-------------|
| `image` | Container images (Docker, OCI) |
| `fs` | Local filesystem |
| `repo` | Git repository (remote) |
| `k8s` | Kubernetes cluster |
| `vm` | Virtual machine images |
| `rootfs` | Root filesystem |

---

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- Trivy installed: `brew install trivy` / `docker run aquasec/trivy`

### Installation

```bash
pip install trivy-wrap
# or
git clone https://github.com/q15004040209-creator/trivy-wrap.git
cd trivy-wrap
```

### Python Demo

```python
from trivy_wrapper import TrivyWrapper

# Scan a container image
scanner = TrivyWrapper()
result = scanner.scan_image("python:3.4-alpine")

# Scan filesystem
result = scanner.scan_fs("./myproject/", scanners=["vuln", "secret", "misconfig"])

# Scan Kubernetes cluster
result = scanner.scan_k8s(context="minikube", report="summary")

# Generate SBOM
sbom = scanner.generate_sbom("ubuntu:22.04", format="cyclonedx-json")

print(result)
```

### Shell Demo

```bash
# Scan container image
./demo.sh image python:3.4-alpine

# Scan filesystem
./demo.sh fs ./myproject/

# Scan Kubernetes
./demo.sh k8s cluster

# Generate SBOM
./demo.sh sbom ubuntu:22.04
```

### Usage Examples

```bash
# Basic image scan
trivy image nginx:latest

# Scan with specific scanners
trivy fs --scanners vuln,secret,misconfig ./myproject/

# Scan Kubernetes cluster
trivy k8s --report summary cluster

# Generate SBOM
trivy image --format cyclonedx-json ubuntu:22.04 > sbom.json

# Scan with severity filter
trivy image --severity HIGH,CRITICAL python:3.4-alpine

# Output in JSON format
trivy image --format json python:3.4-alpine > result.json
```

---

## 📦 API Reference

### `TrivyWrapper`

```python
class TrivyWrapper:
    def scan_image(self, image: str, **kwargs) -> str
    def scan_fs(self, path: str, scanners: list = None, **kwargs) -> str
    def scan_repo(self, repo: str, **kwargs) -> str
    def scan_k8s(self, context: str = None, report: str = "summary", **kwargs) -> str
    def generate_sbom(self, target: str, format: str = "cyclonedx-json", **kwargs) -> str
    def scan_vm(self, image: str, **kwargs) -> str
```

---

## 🐳 Docker Usage

```bash
# Pull trivy image
docker pull aquasec/trivy:latest

# Scan container image
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy image python:3.4-alpine

# Scan local directory
docker run --rm -v $(pwd):/workspace aquasec/trivy fs /workspace
```

---

## 🔧 Configuration

### Trivy Config File

Create `~/.trivy.yaml`:

```yaml
format: json
output: trivy-results.json
severity: HIGH,CRITICAL
scanners: vuln,secret,misconfig
```

### Environment Variables

```bash
export TRIVY_USERNAME="username"
export TRIVY_PASSWORD="password"
export TRIVY_DB_REPOSIT="ghcr.io/aquasecurity/trivy-db:latest"
export TRIVY_SKIP_DB_UPDATE="false"
```

---

## 📄 License

This project follows the same license as the upstream [Trivy](https://github.com/aquasecurity/trivy) project.

---

## 🔗 Links

- [Trivy Official Docs](https://trivy.dev/docs/latest/)
- [Trivy GitHub](https://github.com/aquasecurity/trivy)
- [Scanning Coverage](https://trivy.dev/docs/latest/coverage/)
- [Aqua Security](https://aquasec.com)

---

<br/>

---

## 中文说明

### 什么是 trivy-wrap？

`trivy-wrap` 是对开源安全扫描工具 [Trivy](https://github.com/aquasecurity/trivy) 的 Python/Shell 封装，提供更便捷的接口调用方式。

Trivy 由 [Aqua Security](https://aquasec.com) 开发维护，是一款全面的安全扫描工具，支持容器、Kubernetes、代码仓库、云平台等多种目标。

### 功能特性

- 🔍 **漏洞扫描** — 检测容器镜像和文件系统中的 CVE 漏洞
- ⚙️ **配置检查** — 检测 IaC 配置错误（Terraform、K8s YAML 等）
- 🔑 **敏感信息检测** — 检测代码中的密钥、Token、密码等
- 📋 **SBOM 生成** — 生成软件物料清单，支持 CycloneDX、SPDX 格式
- ☸️ **Kubernetes 安全** — 扫描集群配置和运行状态
- 📦 **多语言支持** — Python, Go, Java, Node.js, .NET, Ruby 等

### 安装方式

```bash
# 通过 pip 安装
pip install trivy-wrap

# 或直接克隆
git clone https://github.com/q15004040209-creator/trivy-wrap.git
cd trivy-wrap
```

### 使用示例

```python
from trivy_wrapper import TrivyWrapper

# 扫描容器镜像
scanner = TrivyWrapper()
result = scanner.scan_image("python:3.4-alpine")

# 扫描本地目录
result = scanner.scan_fs("./myproject/", scanners=["vuln", "secret", "misconfig"])

# 生成 SBOM
sbom = scanner.generate_sbom("ubuntu:22.04", format="cyclonedx-json")
```

### Shell 使用

```bash
./demo.sh image python:3.4-alpine
./demo.sh fs ./myproject/
./demo.sh k8s cluster
./demo.sh sbom ubuntu:22.04
```

### Docker 使用

```bash
docker run --rm aquasec/trivy image python:3.4-alpine
docker run --rm aquasec/trivy fs /workspace
```

### 相关资源

- [Trivy 官方文档](https://trivy.dev/docs/latest/)
- [Trivy GitHub 仓库](https://github.com/aquasecurity/trivy)
- [Aqua Security](https://aquasec.com)

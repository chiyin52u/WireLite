# WireLite

轻量级 WireGuard Web 管理工具。目标环境为 Ubuntu 22.04 / 24.04（amd64），后端 Go，数据存 SQLite，前端编译后嵌入二进制，使用 systemd 管理。

源码仓库：[https://github.com/chiyin52u/WireLite](https://github.com/chiyin52u/WireLite)

## 功能

- 客户端管理：添加、删除、启用、禁用、分配 VPN IP、下载配置和二维码
- 流量统计：总流量、单客户端流量和简单趋势图
- 基础设置：接口、端口、地址段、公网入口、DNS 和默认路由

## 目录

- `api`：HTTP 接口
- `service`：业务逻辑
- `wireguard`：WireGuard 操作
- `database`：SQLite
- `config`：配置读取
- `web`：Vue 3 前端
- `deploy`：安装脚本、生产配置和打包脚本
- `doc`：安装说明、基础设置说明、配置参数说明
- `LICENSE`：MIT 开源许可

`release/wirelite` 是本地打包生成的安装目录，不包含在源码仓库中。

## 文档

- [云服务器安装说明](doc/安装说明.md)
- [基础设置说明](doc/基础设置说明.md)
- [配置参数说明](doc/配置参数说明.md)

## 获取源码

```bash
git clone https://github.com/chiyin52u/WireLite.git
cd WireLite
```

## 本地开发

需要 Go 1.25+。修改前端后先构建 UI：

```bash
cd web
npm install
npm run build
cd ..
go test ./...
go build -o wirelite .
./wirelite -config config.yaml
```

Windows：

```powershell
cd web
npm install
npm run build
cd ..
go test ./...
go build -o wirelite.exe .
.\wirelite.exe -config config.yaml
```

首次启动时，如果当前目录没有 `config.yaml`，程序会自动创建，并生成管理员密码。打开 `http://127.0.0.1:8080`，使用 `config.yaml` 中的 `admin.password` 登录。本地开发默认只监听本机。

## 安装到 Ubuntu 服务器

在 Ubuntu 22.04 / 24.04 服务器上，用 root 或 `sudo` 执行下面这一条即可下载并安装：

```bash
sudo bash -c 'set -euo pipefail; apt-get update; apt-get install -y curl unzip ca-certificates; tmp=$(mktemp -d); curl -fsSL -o "$tmp/wirelite.zip" http://cdn.vshangweb.com/wirelite.zip; unzip -o "$tmp/wirelite.zip" -d "$tmp"; cd "$tmp/wirelite"; bash install.sh'
```

也可以下载 GitHub Release 中的安装包，按 [云服务器安装说明](doc/安装说明.md) 操作。

如果要从源码生成安装包，需要本机已安装 Go 和 Node.js。在项目根目录执行：

```powershell
deploy\pack.cmd
```

Linux 或已确认当前终端没有设置 `GOOS=linux` 时，也可以执行：

```bash
go run deploy/pack.go
```

生成后的目录是 `release/wirelite`。把这一个目录上传到 Ubuntu 服务器后执行：

```bash
cd wirelite
sudo bash install.sh
```

也可以指定参数，例如：

```bash
sudo bash install.sh --binary ./wirelite --endpoint 3.112.23.45
```

参数说明见 [云服务器安装说明](doc/安装说明.md)。安装完成后，管理界面默认监听 `0.0.0.0:8080`，可通过 `http://<服务器公网IP>:8080` 访问。云安全组需要放行 TCP `8080` 和 UDP `51820`。

## 开源许可

本项目使用 [MIT License](LICENSE)。

# WireLite

轻量级 WireGuard Web 管理工具。目标环境为 Ubuntu 22.04 / 24.04，后端 Go，数据存 SQLite，前端编译后嵌入二进制，使用 systemd 管理。

## 目录

- `api`：HTTP 接口
- `service`：业务逻辑
- `wireguard`：WireGuard 操作
- `database`：SQLite
- `config`：配置读取
- `web`：Vue 3 前端
- `deploy`：安装脚本、生产配置和打包脚本
- `release/wirelite`：可直接上传到云服务器的安装目录
- `doc`：安装说明、基础设置说明、配置参数说明

## 文档

- [云服务器安装说明](doc/安装说明.md)
- [基础设置说明](doc/基础设置说明.md)
- [配置参数说明](doc/配置参数说明.md)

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

打开 `http://127.0.0.1:8080`，使用 `config.yaml` 中的 `admin.password` 登录。

## 生成云服务器安装包

需要本机已安装 Go 和 Node.js。在项目根目录执行：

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

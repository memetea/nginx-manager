# ngm — Nginx Manager

在 Linux VPS 上管理 Nginx、反向代理、DNS 和泛域名 HTTPS 证书。Go 单文件程序，内嵌中文 Web 界面，无需 Node.js、Python 或数据库。

Web 控制台由 `ngm web` 临时启动，在前台运行；每次启动生成新的随机登录密钥。退出后 Nginx 继续工作，证书续期由独立的 systemd timer 负责。

## 功能

- 识别 `/etc/os-release`、CPU 架构、root 权限、systemd、Nginx 和本机 80/443 端口。
- 通过系统包管理器安装 Nginx；已有安装保留，配置目录可以指定。
- Cloudflare（默认）与阿里云 DNS，多配置、多域名区域，单独指定默认配置。
- 管理 A/AAAA 解析，Cloudflare 可选代理状态。
- Let's Encrypt DNS-01 签发包含 `example.com` 与 `*.example.com` 的证书，支持测试 CA。
- 域名反向代理到本机 HTTP/HTTPS 端口，支持 WebSocket、HTTP 跳转 HTTPS。
- 自动匹配和复用证书；多级子域名使用独立匹配的证书。
- 配置检测、平滑 reload、失败回滚、中断事务恢复、跨进程操作锁。
- 定时续期：每天检查两次，在证书生命周期达到 2/3 后续期。
- 临时 Web 登录、会话 Cookie、CSRF 校验、Host/Origin 校验、登录限速、空闲关闭、最长运行时间。

## 系统范围

| 系统 | 安装方式 | 备注 |
| --- | --- | --- |
| Ubuntu / Debian | apt-get | systemd 系统 |
| Rocky Linux / AlmaLinux / RHEL 系 | dnf，缺失时使用 yum | Nginx 需要在已启用的软件源中可用 |
| Alibaba Cloud Linux / Anolis OS | dnf，缺失时使用 yum | 主要面向 Alibaba Cloud Linux 3；旧版本取决于软件源和 Nginx 版本 |
| 其他兼容发行版 | 根据 ID_LIKE 识别 | 可使用 `init --no-install` 接入手动安装的 Nginx |

发布目标：Linux amd64 / arm64。自动安装和续期任务要求 root 与 systemd。容器中可以手动安装并启动 Nginx，再使用 `init --no-install`。

程序按上述系统差异实现适配；当前开发机为 Windows，并不代表每个发行版均已完成真实 VPS 验收。真实 DNS API 和 ACME 签发需要用户自己的凭据、域名及网络环境。

## 构建与安装

构建需要 Go 1.26 或更新版本；使用 Make 命令还需要 GNU Make 和 Bash。运行编译后的程序不需要 Go。

```bash
# Linux / macOS 构建 Linux 双架构文件
make build

# 在 Linux VPS 上安装当前架构的产物到 /usr/local/bin/ngm
sudo make install
```

先构建再安装，`make install` 不重复编译，也不需要 Go。可指定版本和安装目录：

```bash
make build VERSION=v0.1.0
make install PREFIX="$HOME/.local"
# 打包暂存，不修改系统目录
make install DESTDIR=/tmp/ngm-package
```

构建无需 `sudo`；如果已经以 root 登录，直接运行 `make build` 和 `make install`。若 `which go` 能找到 Go，而 `sudo` 构建报“go: 未找到命令”，通常是 sudo 的 PATH 不包含 Go 安装目录。脚本会在 PATH 中找不到 Go 时尝试 `/usr/local/go/bin/go`，也可以显式指定：

```bash
go version
make build GO=/usr/local/go/bin/go
# 直接使用脚本时
GO=/usr/local/go/bin/go bash scripts/build.sh
```

如果确实没有安装 Go，请按 [Go 官方安装说明](https://go.dev/doc/install) 安装 1.26 或更新版本，或者在另一台开发机编译后上传产物。

原有 `bash scripts/build.sh`、`sudo bash scripts/install.sh` 仍可直接使用；安装脚本也支持 `PREFIX` 和 `DESTDIR` 环境变量。

```powershell
# Windows PowerShell
.\scripts\build.ps1
```

产物：

```text
dist/ngm-linux-amd64
dist/ngm-linux-arm64
dist/SHA256SUMS
```

将对应架构的文件复制到 VPS：

```bash
scp dist/ngm-linux-amd64 root@VPS_IP:/tmp/ngm
ssh root@VPS_IP 'install -m 0755 /tmp/ngm /usr/local/bin/ngm'
```

如果整个项目已在 VPS 上，也可以执行：

```bash
sudo bash scripts/install.sh
# 或指定编译好的文件
sudo bash scripts/install.sh /path/to/ngm-linux-amd64
```

安装脚本只安装本工具。Nginx 的安装由 Web 中的“安装 / 检查 Nginx”或 `ngm init` 完成。

## 通过 Web 管理

VPS 终端：

```bash
sudo ngm web
```

终端会显示地址、64 位十六进制随机密钥，以及可在电脑上执行的 SSH 转发命令。程序优先使用当前 SSH 连接中的公网服务端 IP；若网卡为私网地址，则通过 HTTPS 服务探测公网出口 IP（最多等待 3 秒）。检测失败时保留 `VPS_IP` 占位符，不影响控制台启动。转发端口跟随实际监听端口，SSH 端口优先从当前连接识别，默认 22。

另开本机终端，复制启动提示中的命令，例如：

```bash
ssh -N -L 18765:127.0.0.1:18765 root@VPS_IP
```

NAT/EIP、多公网 IP、SSH 非 root 用户或跳板连接场景，可以显式指定生成命令所用的信息：

```bash
sudo ngm web --ssh-host 203.0.113.10 --ssh-user admin --ssh-port 2222
```

这些参数只控制 SSH 命令提示，不会修改 SSH 服务、登录权限或防火墙；公网出口 IP 不一定就是 SSH 入口，请核对。

浏览器访问 `http://127.0.0.1:18765`，输入终端显示的密钥。这里的 HTTP 仅运行于本机回环地址，跨主机链路由 SSH 加密。当前版本有意只允许绑定回环 IP，不提供公网监听。

建议按以下顺序操作：

1. 系统设置 → 安装 / 检查 Nginx。
2. 系统设置 → 填写 ACME 邮箱，阅读并同意 CA 条款。调试时可选择测试环境，测试证书不受浏览器信任。
3. DNS 配置 → 选择 Cloudflare 或阿里云 DNS，输入区域，例如 `example.com`，填写凭据并保存。
4. Rocky / Alibaba Cloud Linux 若启用了 SELinux，在系统设置中执行“配置 SELinux 权限”。
5. 站点管理 → 填写 `a.example.com`、`http://127.0.0.1:9090`、公网 IP / EIP，应用配置。
6. 系统设置 → 安装续期任务。程序需安装在固定路径，定时任务会使用该路径。

站点首次添加时自动申请证书；根域名及一级子域名共享区域的泛域名证书。例如 `a.b.example.com` 无法使用 `*.example.com`，程序会为其申请独立证书。

公网 IP 可以手动填写或点击检测。NAT、EIP、代理网络环境下请核对检测结果。网站需要公网入口以及安全组、系统防火墙放行 TCP 80/443；后端默认只监听回环地址，无需将 9090 等端口暴露到公网。

默认空闲 30 分钟、最长开启 2 小时；页面自动轮询不会延长空闲时间。可调整：

```bash
sudo ngm web --listen 127.0.0.1:18765 --idle 20m --max-age 1h
```

`Ctrl+C` 或页面中的“关闭控制台”会关闭服务；已有任务会在完成或失败回滚后退出。任务具有 30 分钟总超时。新进程会生成新密钥，旧密钥和旧会话不能继续使用。“退出登录”只清除会话。

## DNS 凭据

### Cloudflare

域名的权威 DNS 必须由 Cloudflare 托管。API Token 限定到需要管理的区域，授予：

- Zone / Zone / Read。
- Zone / DNS / Edit。

可以提供 Zone ID 以省略常规 DNS 操作中的区域查找。建议仍授予以上两项权限，便于工具及诊断使用。支持 `CF_DNS_API_TOKEN` 环境变量、交互输入或 `--token-file` 文件。

Cloudflare 代理开启时，建议在 Cloudflare 控制台设置 SSL/TLS 为 **Full (strict)**。源站使用本工具申请的 Let's Encrypt 证书。

### 阿里云 DNS

选择 `alidns`，区域对应阿里云云解析 DNS 托管的域名。建议使用 RAM 用户或临时 STS 凭据，限定到相应域名及必要操作：

```text
alidns:DescribeDomainRecords
alidns:AddDomainRecord
alidns:UpdateDomainRecord
alidns:DeleteDomainRecord
```

各 API 的资源级授权规则以阿里云官方文档为准。不要使用仅有 ECS 权限的凭据。

环境变量为 `ALICLOUD_ACCESS_KEY`、`ALICLOUD_SECRET_KEY`，可选 `ALICLOUD_SECURITY_TOKEN`。临时 STS 凭据到期后需要更新，长期自动续期需确保凭据持续有效。

VPS 所在云厂商与 DNS 提供商彼此独立；阿里云 ECS 可以使用 Cloudflare DNS，也可以使用阿里云 DNS。工具不调用 ECS API，不自动修改云安全组。

## 命令行示例

```bash
sudo ngm doctor
sudo ngm init
sudo ngm settings --email admin@example.com --accept-tos

# 默认 Cloudflare，隐藏输入 API Token
sudo ngm profile configure default --zone example.com

# 阿里云，隐藏输入 AccessKey
sudo ngm profile configure aliyun --provider alidns --zone other.com

# 凭据文件方式（文件内容为单个凭据，建议权限 600）
sudo ngm profile configure default --zone example.com --token-file /root/cf-token

# 单独申请根域名 + 泛域名证书；可省略，添加站点会自动申请
sudo ngm cert issue example.com

sudo ngm site add a.example.com --upstream http://127.0.0.1:9090 --ip YOUR_PUBLIC_IP --websocket
sudo ngm site add app.other.com --profile aliyun --upstream http://127.0.0.1:8080 --ip YOUR_PUBLIC_IP

# 已有解析，只调整站点后端
sudo ngm site add a.example.com --upstream http://127.0.0.1:9091 --skip-dns

sudo ngm site list
sudo ngm site disable a.example.com
sudo ngm site enable a.example.com
sudo ngm site remove a.example.com

# 显式清理本工具创建、且内容未被外部修改的 A/AAAA 记录
sudo ngm site remove app.other.com --delete-dns

sudo ngm dns sync a.example.com --ip YOUR_PUBLIC_IP --proxied
sudo ngm cert list
sudo ngm cert renew
# 使用 cert list 中的证书 ID，仅允许删除没有被站点引用的证书
sudo ngm cert delete CERTIFICATE_ID
sudo ngm timer install
```

全局参数放在子命令前；站点名称放在操作之后、操作参数之前：

```bash
sudo ngm --data-dir /var/lib/ngm site add a.example.com --upstream http://127.0.0.1:9090 --skip-dns
```

自定义 Nginx 主配置与 include 目录：

```bash
sudo ngm init --no-install --nginx-conf /etc/nginx/nginx.conf --include-dir /etc/nginx/conf.d
```

主配置的 `http` 块必须已经包含指定目录，例如 `include /etc/nginx/conf.d/*.conf;`。程序检测不到该指令时会拒绝应用，避免修改未被 Nginx 加载的文件。

## 配置应用与恢复

程序只管理 `include` 目录下带专用文件头的 `ngm-*.conf` 文件，不替换用户的主配置或其他站点。修改过程：

1. 检查现有配置、域名冲突，记录旧文件和旧状态到事务日志。
2. 原子写入新文件，执行 `nginx -t`。
3. 检测通过后执行 `nginx -s reload`，保存新状态并结束事务。
4. 失败则恢复旧文件，重新检测和加载；如果恢复失败，保留事务日志。

掉电或进程被强制终止后，下次管理操作会要求先恢复：

```bash
sudo ngm recover
```

DNS 与本机文件无法组成一个原子事务。已经完成的 DNS 同步和证书签发会保留，站点配置失败后可以重试。DNS 创建请求若在网络中断时结果不明确，应到提供商控制台核对；工具不会盲目重复写入冲突记录。

外部已有解析与目标完全一致时可以复用，并标记为非本工具创建；不一致时拒绝覆盖。多条同类型记录、CNAME 冲突，以及阿里云非默认线路或禁用记录，需要先到 DNS 控制台处理。删除站点默认保留 DNS 和证书。

ACME 验证按记录 ID 清理本次创建的 TXT，不清空其他 TXT。当前不支持跨区域 CNAME/NS 验证委派。强制终止进程或清理失败可能留下验证 TXT，应在控制台核对后清理。

## 数据与运维

默认数据目录 `/var/lib/ngm`，目录权限 700，配置和私钥文件权限 600：

```text
config.json         DNS 配置、凭据和 ACME 设置
state.json          站点、证书索引与 DNS 绑定
accounts/           ACME 账户和私钥
certificates/       不可变证书版本，便于失败时继续使用旧证书
operation.lock      跨进程操作锁
transaction.json    尚未完成的配置事务（正常完成后移除）
audit.jsonl         操作时间、类型、成功状态，不记录凭据
```

备份数据目录和 Nginx 配置时，应按照私钥、DNS 凭据的敏感级别保护备份。旧证书版本保留，当前没有自动垃圾回收。

在 Web“SSL 证书”列表中可以查看每张证书的引用站点，并删除未被引用的证书。已停用的站点也算引用，前后端都会阻止删除仍被引用的证书。删除会移除管理记录、停止该证书的自动续期，并清理该证书的全部本机版本文件；全局续期定时任务和其他证书不受影响。这不是向 CA 吊销证书。若以后再次添加相关站点，程序可能重新申请证书。

续期任务：

自动续期默认不启用，需要在 Web“系统设置”中点击“安装续期任务”，或执行 `ngm timer install`。Web 的“SSL 证书”和“系统设置”页面显示 systemd 实际状态、下次检查时间、上次触发时间和最近执行结果；点击刷新可以重新查询。安装成功后，无需保持 Web 控制台开启。

```bash
systemctl status ngm-renew.timer
systemctl list-timers ngm-renew.timer
journalctl -u ngm-renew.service
# 手动触发一次
sudo systemctl start ngm-renew.service
```

证书更新使用新目录，重新生成引用它的管理配置，经 Nginx 检测和 reload 后生效。失败不替换当前加载的密钥对。失败续期会在下一次 timer 运行时重试，详细错误写入 systemd 日志。

SELinux 适配是显式操作：会持久开启 `httpd_can_network_connect`，并为数据目录设置 `httpd_config_t` 标签，不关闭 SELinux。已有自定义安全策略的服务器应先查看相关策略。

## 开发与测试

```bash
go test ./...
go test -race ./...
go vet ./...
node --check internal/web/static/app.js

# 安装了 Nginx 的 Linux 测试机，可执行真实配置与 HTTPS 反代测试
sudo env NGM_INTEGRATION=1 go test ./internal/manager -run TestRealNginx -v
```

默认测试使用 HTTP 模拟 Cloudflare / 阿里云 API，覆盖签名、分页、DNS 归属与冲突、TXT 清理、输入校验、Nginx 事务回滚/恢复、跨进程锁以及 Web 认证、CSRF、Host 校验和过期行为，不修改真实 DNS。

第一版范围是单机 HTTP/HTTPS 反向代理。暂不包含公网管理面板、TCP/UDP stream、负载均衡、多机集中控制、动态公网 IP 自动同步或修改云安全组。

## 参考文档

- [Let's Encrypt DNS-01 验证](https://letsencrypt.org/docs/challenge-types/)
- [lego ACME 库](https://github.com/go-acme/lego)
- [Cloudflare DNS API](https://developers.cloudflare.com/api/resources/dns/subresources/records/)
- [阿里云 DNS API](https://api.aliyun.com/document/Alidns/2015-01-09/overview)
- [Nginx 配置检测与 reload](https://nginx.org/en/docs/switches.html)

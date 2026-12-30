# Cube Portal 管理平台部署

在已完成 [SSO 三节安装](https://github.com/adm-cube-infra/SSO/blob/main/Deploy.md) 的同一台 M 运行。只需要 SSO 和 Portal 两个仓库。Portal 内置管理机 SSH、sudo、策略回执与应用登记。计算节点和其他业务服务在验收之后按需接入。使用 Debian 13（amd64 或 arm64）、root Bash 和默认目录 `/root/lab`。以下是首次部署流程。

首装时确认 `portal.ldap_reader` 与 SSO、Portal、Compute 三端一致，默认为 `CUBE_LDAP_READER`。自定义名称用 `CUBE_` 开头，后接大写英文字母或数字，允许用单个下划线分段，总长不超过 31。其余三个内置服务账号名称不可复用。旧环境的账号、策略和节点绑定不会随配置文件自动迁移。

Portal 与 Compute 的 config.yaml 使用相同的 `site.transport`。新示例为 `dns`，计算节点和管理机用内网域名连接。选 `ip` 时，SSH、节点上报和业务退出使用已配置的管理 IP 或登记的节点 IP，旧配置缺省按 ip 处理。认证、门户、LDAPS 和业务站点仍使用证书覆盖的域名。独立 Web 的 SSH 目标由 web_trust 单独指定。切换后须重新渲染、安装并刷新主机密钥条目，详见 [Portal 网络维护](https://github.com/adm-cube-infra/Portal/blob/main/Deploy.md)。

## 页脚文字

在本站的 `config.yaml` 顶层设置以下可选字段。留空时右侧只显示双时钟。重新生成并部署配置后生效。

```yaml
footer_text: "实验室计算平台"
```

服务器时钟显示北京时间，本地时钟取浏览器设备的时间和 UTC 偏移。两者都显示日期，页面每秒更新，无需轮询服务器。

## 1. 准备管理平台

先确认独立维护账号可登录，核对本地用户、UID/GID，特别是 akadmin 预留的 21030 和 Cube 管理组。已有目录、定制 LDAP 授权、非空 SSSD 配置、已有 NSS 数据库或同名账号需要先人工核对。保留原生认证的启动令牌。让 Portal 域名解析到 M，并核对 web.crt 覆盖该域名。配置文件中的 `portal.recovery_user` 要对应管理机本地应急账号，`portal.admin_email` 和 SMTP 使用可收发信的地址，密码文件提供绝对路径。保留默认端口、目录、OIDC 标识和 LDAP DN。

### 隔离测试环境可选的收件箱

正式站点使用真实的 STARTTLS 邮件服务器并跳过本段。没有 SMTP 的隔离测试网可以使用仓库内的 `lab/`。下方命令执行到 `editor src/Portal/config.yaml` 时，将 `smtp` 段替换为以下内容。收件箱仅在管理机回环地址接收邮件，不向外投递，任何邮箱的验证码都无法用于证明真实邮箱所有权。

```yaml
smtp:
  mode: sink
  host: 127.0.0.1
  port: 10259
  sender: portal@example.test
  user: ""
  password_file: ""
```

### 安装与初始化

```bash
set -euo pipefail
umask 022
apt-get update
apt-get install -y --no-install-recommends postgresql python3-psycopg python3-venv python3-jwt python3-cryptography python3-pil python3-bcrypt libnss-db libpam-sss libnss-sss sssd-ldap sssd-tools openssh-server sudo
systemctl enable --now postgresql
cd /root/lab
source ./site
umask 077
test -s reader.secret
test -s auth/.env
test -s /etc/nginx/conf.d/internal.conf
install -d -m700 guard
git clone https://github.com/adm-cube-infra/Portal.git src/Portal
cp src/Portal/config.example.yaml src/Portal/config.yaml
python3 - <<'PY'
from pathlib import Path
import os,yaml
f = Path("src/Portal/config.yaml")
cfg = yaml.safe_load(f.read_text())
cfg["site"].update(management_ip=os.environ.get("MGMT",os.environ["M"]), internal_domain=os.environ["IN"],
                   external_domain=os.environ["OUT"], host_suffix=os.environ["SUFFIX"])
cfg["portal"]["enrollment_network"] = os.environ["LAN"]
f.write_text(yaml.safe_dump(cfg,allow_unicode=True))
PY
editor src/Portal/config.yaml
python3 src/Portal/configure.py --config "$BASE/src/Portal/config.yaml" --output "$BASE/cube-portal"
getent -s files passwd "$(python3 -c 'import yaml;print(yaml.safe_load(open("src/Portal/config.yaml"))["portal"]["recovery_user"])')" >/dev/null
test ! -s /etc/sssd/sssd.conf
( set -a; source auth/.env; set +a; python3 cube-portal/bootstrap/portal.py )
install -m600 posix config guard/
install -m600 portal.secret guard/portal
install -m600 reader.secret reader
```

此步骤注册 Portal 客户端、角色和 POSIX 权限组，更新 akadmin 属性，设置 LDAP 绑定规则，创建目录与会话服务账号。初始化只执行一次。失败时核对 `/root/lab/*.log` 和原生后台，保留已有密钥。

使用上述测试配置时，在 M 继续安装隔离收件箱。

```bash
cd /root/lab
apt-get install -y python3-aiosmtpd
install -m644 src/Portal/lab/inbox.py /usr/local/lib/cube-inbox.py
install -m644 src/Portal/lab/cube-inbox.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cube-inbox.service
systemctl is-active cube-inbox.service
```

安装后先完成第 2 至 4 节。第 5 节说明如何选择未占用的用户名、生成测试邮箱，并在修改邮箱时读取验证码。收件箱仅在内存保留最近一次验证码，读取即删除。转正式环境时先改用实际 SMTP、重新生成并安装 `credentials/smtp`、重启 cube-policy，再执行 `systemctl disable --now cube-inbox`。

## 2. 在用节点与数据库

创建第一位用户前，在每台已有节点用 `cut -d: -f1,3 /etc/passwd /etc/group` 导出本地名称、UID 和 GID，按节点核对后，仅把永久保留的名称写入清单，分别复制到 M 的 `/root/lab/inventory/c1`、`c2` 等文件。先用 `install -d -m700 /root/lab/inventory` 创建目录。确认没有同名系统组与 21030 等预留 ID 冲突。新节点加入时也要更新清单并重建 `/etc/cube-policy/reserved.json`。

```bash
set -euo pipefail
umask 077
cd /root/lab
source ./site
test -s guard/owner && test -s guard/config && test -s reader.secret
docker inspect "$(docker compose -p auth ps -q server)" >/dev/null
install -m600 cube-portal/credentials/smtp guard/smtp
mkdir -p inventory
cut -d: -f1,3 /etc/passwd /etc/group >inventory/m
# 计算节点的系统账号、应急账号和保留组照原样登记。
# 对已核实、拟同名关联的成员及独立同名主组，将两列中的名称换成 -，保留编号。
# 任一节点仍将该名称列为保留名，都会阻止同名建号。M 的清单不要改。
python3 - <<'PY'
from pathlib import Path
import json
names=set("admin administrator akadmin cubeadmin CUBE_LDAP_READER overleaf-local root user sudo system guest support anonymous".split())
numbers=set()
for f in Path("inventory").glob("*"):
    for row in f.read_text().splitlines():
        name,num=row.split(":")
        names.add(name.lower())
        if 22000<=int(num)<30000: numbers.add(int(num))
Path("reserved.json").write_text(json.dumps(dict(names=sorted(names),numbers=sorted(numbers))))
PY
install -m644 cube-portal/push/events.conf /etc/nginx/conf.d/00-events.conf
nginx -t;systemctl reload nginx
for u in cube-policy cube-check;do useradd -r -M -s /usr/sbin/nologin "$u";done
usermod -aG cube-policy www-data
systemctl restart nginx
for u in cube-policy cube-check root cube-roles;do runuser -u postgres -- createuser "$u";done
runuser -u postgres -- createdb cube_portal
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c 'REVOKE ALL ON DATABASE cube_portal FROM PUBLIC; GRANT CONNECT ON DATABASE cube_portal TO "cube-policy","root","cube-check","cube-roles"'
for s in schema portal replica mail enroll instances;do runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 cube_portal <cube-portal/database/$s.sql;done
python3 cube-portal/database/identity.py --init
cp -r cube-portal/edge .
bash edge/install
```

## 3. 配置网关与门户

管理内网域名 management${SUFFIX}.${IN} 提供节点上报和业务退出接口，务必让 M、计算节点和业务机都能解析。仅内网使用此域名，管理 IP 虚拟主机供本机服务使用，Portal 域名只发布网页、OIDC 和接入路径。通过 `LAN` 限制节点上报，不能把管理 IP 的整个虚拟主机作为公网源站。内部 IP 证书需能通过 `curl https://管理IP/-/health/ready/` 验证。

```bash
cd /root/lab
source ./site
export MGMT=management${SUFFIX}.${IN}
if grep -q '^TRANSPORT = "dns"' cube-portal/policy/engine.py; then getent ahostsv4 "$MGMT"; fi
openssl verify -CAfile ca.crt -verify_hostname "$MGMT" tls.crt
cat >internal.template <<'NGINX'
server {
 listen @M@:443 ssl;
 server_name @MGMT@;
 if ($host != @MGMT@) { return 421; }
 ssl_certificate /root/lab/tls.crt;
 ssl_certificate_key /root/lab/tls.key;
 access_log off;
 allow @M@;
 allow @LAN@;
 # 独立 Web 主机不在接入网段时，逐个放行其真实源地址。
 deny all;
 location = /cube-node/ {
    allow @M@; allow @LAN@; deny all;
    client_max_body_size 1m;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
 }
 location = /edge-end {
    if ($request_method != POST) { return 405; }
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_pass http://unix:/var/lib/cube-check/slo.sock:/slo/logout;
 }
 location / { return 404; }
}
server {
 listen @M@:443 ssl default_server;
 server_name @M@;
 allow @LDAP@;
 allow @M@; deny all;
 # IP 模式下独立 Web 需在 logout.nginx 的 /edge-end 内精确放行其来源和 M，其他来源 deny all。
 include /root/lab/edge/logout.nginx;
 location = /cube-node/ {
    allow @M@; allow @LAN@; deny all;
    client_max_body_size 1m;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
 }
 if ($host != @M@) { return 421; }
 ssl_certificate /root/lab/tls.crt;
 ssl_certificate_key /root/lab/tls.key;
 access_log off;
 client_max_body_size 32m;
 location / {
 proxy_pass http://127.0.0.1:9000;
 proxy_http_version 1.1;
 proxy_set_header Host $http_host;
 proxy_set_header X-Forwarded-Proto https;
 proxy_set_header X-Forwarded-For $remote_addr;
 proxy_set_header Upgrade $http_upgrade;
 proxy_set_header Connection $cube_connection;
 proxy_buffer_size 32k;
 proxy_buffers 8 32k;
 }
}
server {
 listen @M@:443 ssl;
 set $cube_lan_address @M@;
 include /etc/nginx/cube-web.inc;
 server_name @PORTAL@;
 if ($host != @PORTAL@) {return 421;}
 if ($ssl_server_name != @PORTAL@) {return 421;}
 ssl_certificate /root/lab/web.crt;
 ssl_certificate_key /root/lab/web.key;

 location = /cube-toolkit/ {
    allow @M@; allow @LAN@; deny all;
    client_max_body_size 8k;
    proxy_set_header Host $host;
    proxy_set_header X-Cube-Client-IP $remote_addr;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
 }
 location = /join/install.py { alias /usr/local/share/cube-join/install.py; }
 location = /join/package.tgz { alias /usr/local/share/cube-join/package.tgz; }
 location = /join/register {
    client_max_body_size 4k;
    proxy_set_header Host $host;
    proxy_set_header X-Cube-Client-IP $remote_addr;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
 }

 access_log off;
 error_log /dev/null;
 root /usr/local/share/cube-sessions;
 add_header Cache-Control "no-store" always;
 add_header X-Content-Type-Options nosniff always;
 add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" always;
 location ^~ /cube-sessions/api/ {
    access_log syslog:server=unix:/run/cube-notify.sock,tag=cube cube_marker if=$cube_changed;
    client_max_body_size 64k;
    proxy_set_header Host $host;
    proxy_set_header X-Cube-Client-IP $remote_addr;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
}

 location ^~ /static/cube/ {
    alias /usr/local/share/cube-brand/;
    add_header X-Content-Type-Options nosniff always;
    add_header Cache-Control "no-cache" always;
}

 location ^~ /oidc/ {
    proxy_set_header Host $host;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
 }
 location ~ ^/(if|flows)/ { return 302 https://@ID@$request_uri; }
 location = / { try_files /index.html =404; }
 location = /admin/ { try_files /index.html =404; }
 location = /admin { return 302 /admin/; }
 location ~ ^/(app|personal|bindings|ui)[.]js$|^/style[.]css$ {try_files $uri =404;}
 location / {return 404;}
}
NGINX
ldapnet=$(docker network inspect ldap_default --format '{{(index .IPAM.Config 0).Subnet}}')
test -n "$ldapnet"
sed "s|@LDAP@|$ldapnet|g;s/@M@/$M/g;s|@LAN@|$LAN|g;s/@MGMT@/$MGMT/g;s/@ID@/$ID/g;s/@PORTAL@/$PORTAL/g" internal.template >guard/internal.conf
set -euo pipefail
cd /root/lab
install -m644 cube-portal/push/relay.py /usr/local/lib/cube-relay.py
install -d -m755 /etc/cube-policy /usr/local/lib/cube-links
install -m644 native-group /etc/cube-policy/native-group
install -m600 reserved.json /etc/cube-policy/
install -m644 cube-portal/bindings/bridge.py /usr/local/lib/cube-links/
install -m700 cube-portal/bindings/node.py /usr/local/sbin/cube-links-node
install -m644 cube-portal/bindings/cube-links{.socket,@.service,-cleanup.service,-cleanup.timer} cube-portal/policy/cube-directory* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cube-directory.socket cube-links.socket
install -m644 guard/internal.conf /etc/nginx/conf.d/internal.conf
nginx -t
systemctl reload nginx
sleep 1
curl -fsS https://$M/-/health/ready/ -o /dev/null
install -d -m755 /etc/cube-policy /etc/cube-links /usr/local/lib/cube-policy /usr/local/share/cube-sessions /usr/local/share/cube-brand
test -e /etc/cube-links/node || ssh-keygen -q -N "" -f /etc/cube-links/node -t ed25519
test -e /etc/cube-links/web || ssh-keygen -q -N "" -f /etc/cube-links/web -t ed25519
test -s /etc/cube-links/web.pub || ssh-keygen -y -f /etc/cube-links/web >/etc/cube-links/web.pub
test -e /etc/cube-links/toolkit-web || ssh-keygen -q -N "" -f /etc/cube-links/toolkit-web -t ed25519
test -s /etc/cube-links/toolkit-web.pub || ssh-keygen -y -f /etc/cube-links/toolkit-web >/etc/cube-links/toolkit-web.pub
test -s /root/lab/ca.crt
for file in guard/mail-key guard/slo-console;do test -s "$file" || openssl rand -hex 32 >"$file";done
install -m644 guard/owner /etc/cube-policy/owner
install -m644 cube-portal/domains.env /etc/cube-policy/domains.env
install -m644 cube-portal/policy/*.py cube-portal/policy/applications.json /usr/local/lib/cube-policy/
install -m644 cube-portal/policy/{*.js,*.css,index.html} /usr/local/share/cube-sessions/
cp -r cube-sso/brand/assets/. /usr/local/share/cube-brand/
chmod -R a+rX /usr/local/share/cube-brand
install -m644 cube-portal/enforce/posix.py /usr/local/lib/cube-roles.py
install -m600 cube-portal/web-trust.json /etc/cube-policy/
install -m644 cube-portal/policy/jwks.nginx /etc/nginx/cube-jwks.inc
install -m644 cube-portal/policy/cube-cert* /etc/systemd/system/
install -m644 cube-portal/{policy/cube-policy.service,enforce/cube-roles.service,push/cube-roles.timer} /etc/systemd/system/
python3 - <<'PY'
import json,secrets,sys
from pathlib import Path
sys.path.insert(0,'/usr/local/lib/cube-policy')
import engine as e
p=Path('/etc/cube-policy/nodes.json')
if not p.exists():p.write_text(json.dumps({key:secrets.token_hex(32) for key in e.NODES}))
Path('/etc/cube-policy/approved.json').write_text(json.dumps({e.OWNER:Path('/root/lab/owner-email').read_text().strip()}))
cfg=dict(revision=1,actor="initial configuration",defaults=e.DEFAULTS,modes=e.DEFAULT_MODES,force={},roles={},users={})
Path('/root/lab/initial.json').write_text(json.dumps(cfg))
PY
chgrp cube-policy /etc/cube-policy/approved.json
chmod 640 /etc/cube-policy/approved.json
cd /usr/local/lib/cube-policy
runuser -u cube-policy -- python3 -c 'import sys,storage,engine;storage.scalar("INSERT INTO revisions VALUES(1,%s) ON CONFLICT DO NOTHING RETURNING revision",(sys.stdin.read(),)) if not storage.scalar("SELECT count(*) FROM revisions") else None;print(engine.read()["revision"])' </root/lab/initial.json
systemctl daemon-reload
systemctl enable --now cube-policy.service cube-links-cleanup.timer cube-cert.socket cube-cert.timer
systemctl start cube-roles.service
systemctl enable --now cube-roles.timer
set -euo pipefail
cd /root/lab
umask 077
python3 - <<'PY'
import secrets,json
from pathlib import Path
p=Path('guard/slo-clients')
if not p.exists():
 tokens={n:secrets.token_hex(32) for n in ['overleaf','cluster','ai']}
 tokens['console']=Path('guard/slo-console').read_text().strip()
 p.write_text(json.dumps(tokens))
PY
install -m644 cube-sso/slo/server.py /usr/local/lib/cube-slo.py
install -m644 cube-portal/enforce/status.py /usr/local/lib/cube-check.py
install -m644 cube-portal/push/hub.py /usr/local/lib/cube-hub.py
install -m644 cube-sso/slo/cube-slo.service cube-portal/enforce/cube-check.service cube-portal/push/cube-push.{socket,service} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cube-check cube-slo cube-push.socket cube-push.service
for f in /etc/nginx/conf.d/cube.conf /etc/nginx/conf.d/internal.conf guard/internal.conf internal.template;do
  if ! grep -q cube-jwks.inc "$f";then
    sed -i '0,/^ location \/ {/s@^ location / {@ include /etc/nginx/cube-jwks.inc;\n location / {@' "$f"
  fi
done
sed -i 's@^ access_log off;@ access_log syslog:server=unix:/run/cube-notify.sock,tag=cube cube_session_marker if=$cube_session_change;@' /etc/nginx/conf.d/cube.conf
nginx -t && systemctl reload nginx
cd /root/lab
cat >/etc/systemd/system/cube-enroll.service <<'UNIT'
[Unit]
Description=Reconcile Cube enrollment
After=postgresql.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/cube-policy/provision.py
TimeoutStartSec=300
UMask=0077
UNIT
cat >/etc/systemd/system/cube-enroll.timer <<'UNIT'
[Timer]
OnBootSec=15
OnUnitInactiveSec=4
AccuracySec=1
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now cube-enroll.timer
systemctl start cube-enroll.service
systemctl restart cube-push

cat >app-proxy <<'SH'
set -euo pipefail
cd /root/lab
source ./site
app=$1
port=$2
host=$(cat "$app/host")
test -s "/etc/nginx/$app-module.inc"
test -f "/etc/nginx/$app-extra.inc" || touch "/etc/nginx/$app-extra.inc"
sed -e '1d' -e "s/@ID@/$host/g;s/@M@/$M/g;s/ default_server//;s/:9000;/:$port;/" \
    -e "/^ location \\/ {/i\\ include /etc/nginx/$app-module.inc;\\n include /etc/nginx/$app-extra.inc;" \
    id.template >"/etc/nginx/conf.d/$app.conf"
nginx -t && systemctl reload nginx
SH
endpoint=$MGMT
if grep -q '^TRANSPORT = "ip"' cube-portal/policy/engine.py; then endpoint=$M; fi
bash edge/install-addresses controller "$endpoint" "$M" "$ID"
```

## 4. 在 M 启用管理节点身份

会修改 PAM、NSS、SSSD、sudo 和 SSH。通过本地控制台或独立维护通道操作，保留当前 root 连接。先在新会话确认应急账号能本地登录。已有 SSSD 或其他身份源时先备份并人工合并，以下首装命令针对干净的管理机。确认 `/etc/cube-policy/nodes.json`、`/root/lab/reader` 和 `/usr/local/share/ca-certificates/cube.crt` 已安装。

```bash
bash /root/lab/cube-portal/management/install
```

SSH 密码认证先用节点本地策略检查授权。未获授权时，PAM 直接按失败路径延迟返回，跳过本地和 LDAP 密码校验。因此目录侧不会记录这类密码尝试，排查时查看节点的 SSH 失败日志。已授权用户仍走原密码栈。密钥登录和密码登录均保留 account 阶段复核。外网入口的 `/etc/pam.d/cube-external` 须继续包含 `@include sshd`。

升级时保留本地控制台和已登录的维护会话，先更新管理节点，再逐台更新计算节点。检查 `/etc/pam.d/sshd` 中的 `pam_faildelay.so` 和 `auth requisite pam_exec.so quiet /usr/local/sbin/cube-ssh` 均位于 `@include cube-auth` 前。分别验证应急账号、已授权账号和未授权测试账号。对同一未授权账号，在同一入口用相同客户端分别提交正确和错误密码，两次均应延迟提示拒绝，重试次数和最终断开方式相同。已启用外网时也要在外网入口复核。

另开终端以 akadmin 登录管理 IP，核对 `id`、`sudo -n id -u`。若身份查不到，先检查 LDAP 的 636 证书、reader 密码和策略回执。恢复时在本地控制台还原 `m-ssh-before.tar`，核对新增的 `60-cube.conf`、sudo 和 PAM 文件，验证 `sshd -t`、`visudo -c` 后再重新加载 SSH。

## 5. 验收与接入

LDAP 如未就绪，先查看 `docker compose -p ldap -f ldap/compose.yaml logs --tail=80`，确认管理 IP 证书、令牌和 ldap_default 网段。重建 Docker 网络后同步更新 internal.conf 的放行范围。先在 M 上检查。`cube-roles` 和 `cube-enroll` 是按需执行的单元，查退出结果和定时器。

```bash
systemctl is-active cube-policy cube-check cube-push cube-delivery cube-slo cube-enroll.timer cube-roles.timer
systemctl show -p Result cube-roles cube-enroll
curl -fsS "https://$PORTAL/" -o /dev/null
journalctl -u cube-policy -u cube-enroll -u cube-roles --no-pager -n 30
```

异机 Usage 启用后，用有节点管理权限的账号打开对应站点的「管理员设置 → 权限同步」。确认已授权的节点、版本、连接状态和复核结果，间隔 20 秒刷新再检查。授权回执成功和报告文件可用需要分别核验。

- 管理机的 `cube-push` 写入 `/run/cube-push/report/status.json`。检查文件更新时间和管理机、业务机的时钟。管理机的 `cube-delivery` 按台账实例的来源范围选取节点，把连接编号转换为节点别名，再随授权快照推送。
- 业务机检查 `cube-edge-<站点标识>` 服务和相应 Usage 容器内 `/run/cube-report/status.json`。文件中的节点键应为 `c1`、`c2` 等别名。空来源实例可正常接收报告且不显示节点。
- 报告缺失、过期或与当前策略版本、投影批次不符时，台账会提示暂时无法获取状态。不要据此重授权限。检查管理机的 `journalctl -u cube-push -u cube-delivery` 和接收端日志，避免公开完整快照中的成员和会话数据。

浏览器打开 `https://portal<后缀>.<内网域名>/admin/`，用 akadmin 登录。首次只应看到管理节点和 IAM。创建普通账号前，先在 M 检查用户名。人员用户名为 2 至 31 位，小写英文字母开头，字母仅限小写，可含数字、短横线和下划线。保留 CUBE_、cube-、authentik- 前缀，不区分大小写。第 2 节保留清单中明确列出的账号名和组名均已保留，即使计算节点还没有接入，创建同名 Cube ID 也会提示“该账号已被系统保留”。用户名和邮箱分别填写，无需与现有 Linux 登录名一致。不要删除保留项或改动原账号。

使用隔离收件箱验收时，在 M 的同一个 root 终端执行以下两步。正式环境请使用未被占用的用户名和成员实际可收信的邮箱。

1. 生成一组测试值。在门户用户管理中新建用户，填入输出的用户名和邮箱。管理员核对邮箱后，手工填写 12 至 128 位初始密码或点击“随机生成”获取 24 位密码。初始密码明文显示，请在提交前妥善交付。创建时检查邮箱格式和唯一性，无需验证码。

```bash
test_user=$(python3 - <<'PYNAME'
import json, secrets
from pathlib import Path
reserved = set(json.loads(Path("/etc/cube-policy/reserved.json").read_text())["names"])
while True:
    name = "check-" + secrets.token_hex(4)
    if name not in reserved:
        print(name)
        break
PYNAME
)
test -n "$test_user" || exit 1
test_email="$test_user@campus.test"
printf '用户名 %s\n邮箱 %s\n' "$test_user" "$test_email"
```

2. 新建账号提交后，等待策略生效。要验收修改邮箱流程，可在“修改邮箱”中填写另一个未占用的测试地址（将原邮箱中的 `@campus.test` 替换为 `-updated@campus.test`），点击“发送验证码”。收到发送成功提示后，在原终端读取验证码并填回网页提交。验证码只可读取一次。

```bash
python3 /root/lab/src/Portal/lab/read-code.py "$test_user-updated@campus.test"
```

检查策略进度到“已生效”，再使用独立浏览器验证普通账号只能访问授权应用。若卡在同步中，查看回执指向的节点和服务，核对证书、时间与 DNS，再看对应服务日志。

管理机和计算节点的架构可以不同。接入包同时携带 amd64 与 arm64 的 cloudflared，安装器由计算节点本机选择并校验，证书轮换和管理地址刷新仍维护同一个 package.tgz。如需接入计算节点，继续 [Compute 部署](https://github.com/adm-cube-infra/Compute/blob/main/Deploy.md)。无需登记计算节点即可部署 [AI](https://github.com/adm-cube-infra/AI/blob/main/Deploy.md)、[Overleaf](https://github.com/adm-cube-infra/Ayakaleaf/blob/cube-server-pro/Deploy.md)、[Usage](https://github.com/adm-cube-infra/Usage/blob/cube-main/Deploy.md)。反向代理生成器 `app-proxy` 使用首装时生成的 `id.template`，需要各实例先安装自己的本地接收端。若使用两个同类型实例，分别修改目录名、Compose 项目、主机端口和监听地址。每次先登记再部署，最后启用并等待回执。导出的接入配置与实例 ID 绑定，移除重建后需重新领取。

## 6. 更新

备份数据库 `runuser -u postgres -- pg_dump -Fc cube_portal >portal.dump`，保存 `/etc/cube-policy`、`/etc/cube-links`、`guard`、节点目录、认证数据库和各应用密钥。升级时先生成新的输出目录并比对变动，只替换代码和单元，保留运行时的 `registered.json`、首版策略以后的修订和密钥。先执行 `nginx -t`、`systemctl daemon-reload`，再重启发生变化的服务，核对回执。恢复时同时恢复匹配的数据库和配置。

## 7. 可选 Cloudflare Access 和 Tunnel

只部署内网可略过本节。所有操作限定在本次站点的专用对象。确认域名未占用，保留现有 WARP 注册和其他身份源。公网认证、门户及 Web 应用证书链放在 M 的 `/root/lab/public.crt`，私钥放在 `public.key`，权限 0600。

### 配置认证回调

完成内网登录后，在 authentik 核对 akadmin 的真实邮箱并通过门户的邮箱验证流程更新，避免把默认占位邮箱用于 Access。需要外网的 Web 应用应在登记时填公网地址。先登记至少一个带公网地址的 AI、Usage 或 BMC，确保 `Cube Cloudflare lab grants` 已由应用注册创建。仅使用 SSH 时，先在 authentik 后台创建同名 OAuth2 Scope Mapping，Scope 为 `profile`，Expression 填两行 `return {` 和 `}`。

站点管理员将 Cloudflare 团队短名、独立的 OIDC client_id 和 client_secret_file 绝对路径写入 `src/Portal/config.yaml` 的 cloudflare 部分。用下列命令更新门户回调和创建 Access 客户端，只在此部署创建的目录上执行。保持原有 portal.secret 和身份初始化文件，脚本只更新公网相关对象。

```bash
cd /root/lab
source site
umask 077
test -s guard/cloud-oidc || openssl rand -hex 32 >guard/cloud-oidc
# client_secret_file 填 /root/lab/guard/cloud-oidc
editor src/Portal/config.yaml
( set -a;source auth/.env;set +a;python3 cube-portal/bootstrap/access.py )
```

确认授权回调只包含自己的团队 URL，OIDC 客户端使用授权码、签名和 PKCE。保留 `Cube Cloudflare lab grants` 的名称和字典结构，后续节点外网开关会更新它。

### 身份源与 Access 应用

用 `https://id<后缀>.<外网域名>/application/o/` 作为下表基址。创建自定义 OIDC 身份源。当前 `policy/node_cloud.py` 校验名称，必须使用 `Cube ID Test`，不要接管同名的已有对象。团队回调为 `https://团队短名.cloudflareaccess.com/cdn-cgi/access/callback`。填入上节同一 client_id 和 secret，启用 PKCE，授权、令牌、JWKS 地址分别追加 `authorize/`、`token/`、`客户端ID/jwks/`，请求 openid、email、profile。将下表声明名加入 IdP 返回的自定义声明列表。

每项使用独立的自托管应用。Allow 规则选择该 OIDC 身份源的指定声明，值为 `allow`。原生后台使用单独路径应用并记录 AUD。计算节点由门户自动管理。先配策略再发布入口。

| 目标 | 声明或例外 |
|---|---|
| Portal 与认证站需要保护的页面 | `external_iam` |
| 认证站 `/if/admin` 及子路径 | `cube_native_admin` |
| AI、Usage | 各实例接入配置的 `access_claim`。仅 AI 的 `/v1/*` 跳过 Access，仍由 AI 鉴权 |
| 管理节点 SSH | `ssh_external_m` |
| Overleaf | 全站不加 Access，保留自己的登录和 Git 认证 |

认证站免 Access 的路径包括 `/application/o/*`、`/static/*`、`/flows/-/default/authentication/*`，以及 `/if/flow/` 和 `/api/v3/flows/executor/` 下的 default-authentication-flow、default-invalidation-flow、default-provider-authorization-implicit-consent-flow 和 default-provider-invalidation-flow 各自路径及子路径。先测试未登录浏览器不会被重定向回同一 Access 登录页。

### 管理端凭据

补齐 Portal 配置中的 account、zone、idp、audience、token_file、client_secret_file。Token 仅用于相应账号的 Tunnel、Access 应用、身份源及目标区域 DNS 操作，密钥文件用绝对路径。保留原站点和目录配置，重新渲染到新目录。

```bash
cd /root/lab
source site
editor src/Portal/config.yaml
python3 src/Portal/configure.py --config "$BASE/src/Portal/config.yaml" --output "$BASE/portal-wan"
install -m644 portal-wan/native-admin.json /etc/cube-policy/
install -m644 portal-wan/policy/{node_cloud,console,personal}.py /usr/local/lib/cube-policy/
systemd-creds encrypt --with-key=host --name=cloud portal-wan/credentials/cloud guard/cloud.cred
install -d /etc/systemd/system/cube-enroll.service.d
printf '[Service]\nLoadCredentialEncrypted=cloud:/root/lab/guard/cloud.cred\n' >/etc/systemd/system/cube-enroll.service.d/cloud.conf
install -m644 portal-wan/policy/{access_cleanup,lifecycle}.py /usr/local/lib/cube-policy/
install -m644 portal-wan/policy/cube-access-cleanup.{service,timer} /etc/systemd/system/
systemd-creds encrypt --with-key=host --name=access portal-wan/credentials/access guard/access.cred
install -d /etc/systemd/system/cube-policy.service.d
printf '[Service]\nEnvironment=CUBE_ACCESS_SYNC=1\n' >/etc/systemd/system/cube-policy.service.d/access.conf
systemctl daemon-reload
systemctl enable --now cube-access-cleanup.timer
systemctl is-active cube-access-cleanup.timer
systemctl restart cube-policy
# 以下仅在准备发布管理节点外网 SSH 时执行。
sed 's/@NODE@/m/g' cube-portal/management/ssh/sshd.conf >/etc/ssh/cube-external.conf
echo '@include sshd' >/etc/pam.d/cube-external
install -m644 cube-portal/management/ssh/cube-external.service /etc/systemd/system/
sshd -t -f /etc/ssh/cube-external.conf
systemctl daemon-reload
# 完成下文管理节点的 Access、Tunnel 和 DNS 配置后再启用。
systemctl enable --now cube-external
```

开启 Access 后，修改邮箱会等待旧邮箱的 Access 会话和席位核对。仅内网部署无需开启此任务。定时器每次执行结束 10 秒后检查下一笔任务。若门户显示等待，检查 `systemctl list-timers cube-access-cleanup.timer` 和 `journalctl -u cube-access-cleanup.service`。若身份源不符、席位共享或关联 WARP，保留现场并人工核对。升级已有站点时，同时更新 lifecycle.py、定时器及加密凭据。

### BMC 独立外网授权

在应用管理登记业务应用时，填写内网域名或 HTTPS 入口，可带端口。内外网入口均不接受 IP 字面量。计算节点接入时填写节点名称和自选内网完整域名，核对管理机解析出的唯一 IPv4。外网 SSH 可指定同一 Cloudflare 区域内的另一个域名，也可等开通时填写。内网 SSH 域名不含协议或端口，例如 `gpu-a.example.edu`。节点编号不限制域名。

在应用管理中选择「BMC 接入」，填写内网 HTTPS 域名和可选的外网 HTTPS 域名。核对管理机解析的唯一 IPv4 与设备的 RADIUS 来源一致。每台设备使用不同域名，分别保存 RADIUS 密钥并在设备配置完成后启用。未填公网入口的设备默认关闭外网。新登记且填写公网入口的 BMC 默认使用「独立授权」，授予「操作员」或「管理员」后可以在内网登录。需要从外网进入时，在同一设备的用户或角色授权中再允许「外网访问」。仅允许外网而没有设备登录权时，不能登录。操作员返回 H=3，管理员返回 H=4。管理员包含操作员资格，明确拒绝操作员会阻止普通成员在该设备登录。KVM 与虚拟介质由设备共享开关控制。

1. 从每台设备的「手动接入配置」复制自己的 Access 声明。在 Cloudflare 的 Cube ID OIDC 身份源中追加这些自定义声明，保留其他应用的声明。使用同一个身份源，每台设备单独创建自托管应用，限定相应域名和身份源，以该设备的 OIDC 声明等于 `allow` 作为允许条件。不要把多台设备的允许条件合并到同一策略。
2. 先配置 Access，再发布 DNS。每个公网域名通过 Tunnel 到回环 Nginx，按域名反代到相应设备的 HTTPS 地址。配置回源证书校验、WebSocket 升级以及每个应用各自的 Access 受众校验。不要向设备转发 Access 的 JWT 或登录 Cookie。下方通用生成器不自动添加 BMC 路由。
3. 使用同一个账号分别验证两台设备，互换外网授权后用新的浏览器会话复核。外网仅负责入口，设备登录仍由设备处理。撤权后已签发的 Access 会话、已建立的 WebSocket 和设备本地会话可能继续有效。紧急场景需另行撤销 Access 会话并在设备侧结束已有连接。实体设备还应单独验收 KVM 和虚拟介质。

### 公网反代与发布

以下生成器匹配本指南的目录结构，M 的 Tunnel 在同机访问 127.0.0.1:8443。新增应用后重新生成。管理 IP 站点和接入接口不对公网开放。

```bash
cd /root/lab
source site
cat >id-public.inc <<'NGINX'

 location ^~ /if/flow/initial-setup { return 404; }
 location ^~ /outpost.goauthentik.io/ { return 404; }
 location ^~ /-/ { return 404; }
 location = /cube-admin-start {
   add_header Set-Cookie "cube_admin_start=1; Path=/if/admin; Max-Age=120; Secure; HttpOnly; SameSite=Lax" always;
   add_header Cache-Control "private, no-store" always;
   return 302 /if/admin/;
 }
 location = /_cube_denied { internal; return 404; }
  location = /_cube_admin {
   internal;
   proxy_pass_request_headers off;
   proxy_pass_request_body off;
   proxy_method GET;
   proxy_set_header Content-Length "";
   proxy_set_header Host $host;
   proxy_set_header Cookie $http_cookie;
   proxy_set_header X-Cube-JWT $http_cf_access_jwt_assertion;
   proxy_pass http://unix:/run/cube-policy/admin.sock:/native-admin-check;
 }
 location ^~ /if/admin {
   if ($cookie_cube_admin_start != 1) {return 302 /cube-admin-start;}
   auth_request /_cube_admin;
   error_page 401 403 =404 /_cube_denied;
   proxy_set_header Authorization "";
   add_header Cache-Control "private, no-store" always;

 proxy_pass http://127.0.0.1:9000;
 proxy_http_version 1.1;
 proxy_set_header Host $http_host;
 proxy_set_header X-Forwarded-Proto https;
 proxy_set_header X-Forwarded-For $remote_addr;
 proxy_set_header Upgrade $http_upgrade;
 proxy_set_header Connection $cube_connection;
 proxy_buffer_size 32k;
 proxy_buffers 8 32k;

 }

NGINX
python3 - <<'PY'
import os,re
from pathlib import Path
lab=Path('/root/lab')
root=Path('/etc/nginx/conf.d')
ip=os.environ["M"]
def public(s):
    s=re.sub(r"(?m)^ (?:set \$cube_lan_address [^;]+|include /etc/nginx/cube-web[.]inc);\n", "", s)
    s=(s.replace(' default_server;', ';')
        .replace('/root/lab/web.', '/root/lab/public.')
        .replace('listen '+ip+':443 ssl;', 'listen 127.0.0.1:8443 ssl;\n port_in_redirect off;'))
    if (re.findall(r"(?m)^\s*listen\s+([^;]+);", s) != ["127.0.0.1:8443 ssl"]
            or "cube-web.inc" in s or "$cube_lan_address" in s):
        raise ValueError("请核对公网虚拟主机监听地址和模板")
    return s
servers=[]
s=(root/'cube.conf').read_text().split('server {',1)[1]
s=s.replace(' location / {',(lab/'id-public.inc').read_text()+'\n location / {')
servers.append(public('server {'+s.replace(os.environ['IN'],os.environ['OUT'])))
s='server {'+next(part for part in (root/'internal.conf').read_text().split('server {')[1:]
                  if ' location = /join/install.py' in part)
start=min(s.index(' location = /join/install.py'),s.find(' location = /cube-toolkit/') if ' location = /cube-toolkit/' in s else len(s))
s=s[:start]+' location ^~ /join/ {return 404;}\n location ^~ /cube-toolkit/ {return 404;}\n'+s[s.index(' access_log off;'):]
servers.append(public(s.replace(os.environ['IN'],os.environ['OUT'])))
import json
for folder in lab.glob('*/access.json'):
    app=folder.parent.name
    if not re.fullmatch('[a-z0-9-]+',app): continue
    d=json.loads(folder.read_text())
    if not d.get('CUBE_EXTERNAL_HOST'): continue
    s=(root/(app+'.conf')).read_text()
    s=s.replace(d['CUBE_INTERNAL_HOST'],d['CUBE_EXTERNAL_HOST'])
    s=s.replace('include /etc/nginx/'+app+'-module.inc;','location ^~ /cube-module/ {return 404;}')
    if set(d['receiver']['clients']) & {'ai', 'overleaf', 'usage'}:
        s=s.replace('include /etc/nginx/'+app+'-extra.inc;','location ^~ /internal/ {return 404;}')
    if 'overleaf' in d['receiver']['clients']:
        s=s.replace(' location / {',' location ^~ /cube/ {return 404;}\n location / {')
    servers.append(public(s))
(root/'public.conf').write_text('\n'.join(servers))
PY
nginx -t && systemctl reload nginx
```

公网入口使用标准 HTTPS 443。生成器会在每个公网 `server` 中设置 `port_in_redirect off;`，防止 Nginx 将回源端口 8443 写入本地跳转。已部署站点可在原公网配置的对应 `server` 中补上这行，执行 `nginx -t && systemctl reload nginx`。保留 Tunnel 的回源端口和原有 Access 规则。检查 `/if/admin/` 与 `/cube-admin-start` 的 302 响应，确认 `Location` 仍使用公网域名且没有 `:8443`。非标准公网端口需按实际入口单独设置。

在 Zero Trust 创建专用管理 Tunnel，在 M 按该 Tunnel 的安装指令运行 cloudflared。每个 Web 公网主机名指向 `https://127.0.0.1:8443`，分别设置 Origin Server Name 和 HTTP Host Header 为对应公网域名，保留 TLS 验证。管理节点 SSH 指向 `ssh://127.0.0.1:2222`。计算节点只从门户“开通外网 SSH”逐台发布。

### 核对 SSH 外网权限和连接配置

在授权表单中核对目标节点的「SSH 登录」和「外网访问模式」。禁止外网访问会阻止所有账号从外网连接。跟随使用权限时沿用 SSH 登录授权，独立授权时还需允许「外网访问」。IAM 超级管理员继承两个权限，仍受全局强制拒绝、外网模式和节点启用状态限制。账号还需要有效计算身份。授予权限不会自动发布入口。

「连接配置」只对具备两项有效权限、已配置外网域名且入口已就绪的节点提供外网地址、浏览器连接、cloudflared 命令和 VS Code 配置。新建的计算节点 Access 应用使用 SSH 类型。管理节点和已有的 SSH 应用需在 Cloudflare Access 中为同一公网域名开启浏览器渲染并选择 SSH，保留原有 Allow 规则、身份源和 Tunnel 路由。浏览器通过 Access 后仍需登录节点。超级管理员可以在自己有 SSH 登录权限的节点下查看未开通或未就绪的提示。排查时按以下顺序核对。

1. 在 M 核对 `/etc/cube-policy/domains.env` 中的 `CUBE_EXTERNAL_DOMAIN` 和 `CUBE_HOST_SUFFIX`。检查生成的节点域名与实际公网路由一致。
2. 管理节点由管理员手工发布。门户检查 `/etc/ssh/cube-external.conf` 存在且 `systemctl is-active cube-external.service` 返回 `active`。此检查只能确认本机服务，无法发现单独删除的 Cloudflare 路由或 DNS。若只保留 Web 外网访问，停用该 SSH 专用单元。
3. 计算节点须在门户完成「开通外网 SSH」，等待节点回到「已启用」且外网开关已打开。发布中或失败时检查接入进度和回执。即使授权已生效，此时也不会生成外网连接命令。

从不解析内网域名的客户端分别验证已授权、无授权、退出和撤权，核对各 OIDC 回调。SSH 客户端使用 `ProxyCommand cloudflared access ssh --hostname %h` 并继续按节点要求认证。撤下时先从门户逐台撤销计算节点外网。在 M 执行 `systemctl disable --now cube-external.service`，确认专用 SSH 已停止，再清理本次管理 Tunnel 的路由、应用、DNS 和身份源。不要删除共享对象。

## 可选模块 · BMC

在管理节点执行 [Cube BMC 部署指南](https://github.com/adm-cube-infra/BMC/blob/main/Deploy.md)，然后由超级管理员在「应用管理 → BMC 接入」逐台填写内网域名、核对解析地址、生成独立 RADIUS 配置、在设备端保存并回到门户确认启用。首台登记时启动监听，最后一台移除后停止。每台单独授权，不依赖计算节点。撤权影响新登录，已有会话由设备管理。

## 升级实例关联与台账管理范围

备份门户 PostgreSQL、业务库及配置，等待在途变更结束。保留实例 UUID、模块主密钥和原站点目录。在维护窗口更新管理端、各站点的 `edge/replica.py` 和业务端组件，再恢复推送。按各站点指南重新导出接入配置并核对 `binding_token`。AI 与 Overleaf 在站点本机构建 `edge/binding-site`。默认 Debian 源不可达时，可为构建命令增加 `--build-arg DEBIAN_MIRROR=mirrors.bfsu.edu.cn`。Usage 先执行增量数据库迁移。内网 nginx 仅允许管理机访问 `/internal/cube-bindings`，外网明确返回 404。

替换身份关联 socket 服务与清理单元，执行 `systemctl daemon-reload`、`systemctl enable --now cube-links-cleanup.timer`。重启已更新的策略、推送及站点接收服务。验收时先检查每站启用探测，再用非管理员隔离账号逐站预览、关联、冻结和恢复。检查其他站点不受影响。超时查门户审计与 `journalctl -u cube-links-cleanup.service`，等待结果确认，禁止直接清空等待记录。

在应用管理里编辑待启用或已启用 Usage 的管理范围。手动选择可留空，全部模式包括以后接入的计算节点。移除会清除本实例对应的单节点规则并终止 Cube 记录共享，保留历史归属。已有全局管理权限覆盖新范围。查看变更预览，确认后核对策略生效，再测试重新加入。采集器需要另外部署。

## 内部证书验收

使用同一版本系列的 SSO 首装指南。确认 M 上存在 /root/lab/cube-sso/bootstrap/pki.py、ca.key、ca.crt、tls.crt 和 tls.key。证书服务依赖本机 PostgreSQL、Docker 和 systemd，随上面的门户安装命令启用。核对以下状态。

```bash
systemctl is-active cube-cert.socket cube-cert.timer
systemctl start cube-cert.service
journalctl -u cube-cert.service -n 10 --no-pager
```

用超级管理员登录门户，进入授权管理 → 证书管理。初装有四张内部证书，使用标准路径在 M 部署 Usage 后增加三张 MySQL 证书。每套已接入受限信任通道的异机 Usage 另列三张，按站点名称和完整实例 UUID 区分。Web 泛域名证书继续由 Nginx 独立维护。普通成员和委派管理员均无证书入口。证书服务复用门户 SMTP 设置。隔离收件箱只记录到期邮件的收件事件，不转发。

建议先在隔离环境验证轮换，保留本地 root 登录。更换根 CA 前检查节点均在线、同机 Web 服务和计算节点安装包均使用当前版本。更换后测试全新浏览器登录、各节点 LDAPS 查询和应用登录。非标准数据库卷和自定义信任链需要管理员另行分发或轮换。详见[证书运维](https://github.com/adm-cube-infra/Docs/blob/main/superadmin-guide/certificates.md)。

### 已有环境更新

先备份数据库、证书、站点配置和旧渲染树。确认没有正在执行的轮换。使用原 config.yaml 在新目录运行 configure.py，按前文安装 policy 下的 Python、JS 和 systemd 单元以及 web-trust.json、jwks.nginx。重跑 database/mail.sql（以 postgres 用户在 cube_portal 数据库执行，幂等）。在认证域名与管理 IP 的 Nginx server 中加入 `include /etc/nginx/cube-jwks.inc;`，已发布的公网 ID 也应同步。保留原 Portal 站点及其他反代。执行 systemctl daemon-reload、systemctl restart cube-policy、nginx -t、systemctl reload nginx、systemctl start cube-cert.service。对照认证域名和管理 IP 下同一应用的 /application/o/应用slug/jwks/ 响应，确认均包含当前公钥。只安装 SSO 的环境无需引入该网关。

### 独立 Web 主机 W

M 保留 Portal、SSO 和管理入口。W 可以单独承载任意一项或多项业务，支持与 M 不同的处理器架构。参考部署使用 DNS 模式。管理机、Web 主机及计算节点均解析相同的内部域名。ID、管理域名、门户指向 M，业务域名指向 W。每个名称只返回一个 IPv4。W 必须能访问 M 的内部 HTTPS，M 能访问 W 的业务 HTTPS 和受限维护 SSH。异机 Usage 还需计算节点能以 SSH 直达 W。

1. 在 M 生成下节的 web 密钥，核对 W 主机指纹，将每个实际使用的维护主机名加入 web-hosts。只传 web.pub 公钥和 ca.crt。将 M 的 /root/lab/id.template 和 site 文件复制到 W 的 /root/lab，核对 site 中没有现场额外凭据。W 在 /root/lab/src 下检出对应版本的 SSO 和 Portal，供使用静态模板和 edge 目录。无需安装第二套 SSO 和 Portal。
2. 在 W 单独安装覆盖业务域名的 HTTPS 证书 web.crt 和私钥 web.key，权限 0600。不要复制管理机内部 tls.key、内部 CA 私钥、auth 目录或门户数据库。以下为 W 首装示例，替换示例地址与 WEB_HOST。使用与业务站点共用的一个稳定域名作为 W 的地址检查目标，也可单独建立解析。即使尚未部署 Usage，也可以使用 AI 或其他本站域名。

```bash
set -euo pipefail
umask 077
cd /root/lab
apt-get update
apt-get install -y docker.io docker-cli docker-compose docker-buildx nginx python3-yaml python3-requests python3-cryptography openssl ca-certificates openssh-server curl git
systemctl enable --now docker nginx
test ! -e edge
cp -r src/Portal/edge .
echo 'export WEB_IP=192.0.2.20 WEB_HOST=web-demo.internal.example.org' >>site
bash edge/install-web
```

3. 在 IAM 分别登记应用，把各自的接入 JSON 只传到 W 对应站点目录。按下节配置 web_trust，再按业务仓库 Deploy.md 在 W 安装接收端和应用。站点目录、回环端口与容器名均须独立。W 使用 app-proxy 生成业务入口。M 的端口和地址保留用于来源检查、认证回调和令牌验证。W 的公网防火墙与 M 分别配置。
4. 启用后登录各服务，核对策略版本、Usage 个人摘要及统一退出。用节点实际采集检查转发凭据。分别在 M、W 运行 `systemctl start cube-addresses` 检查地址。M 和 W 同时改址时先在两台主机更新网卡和 DNS，再刷新。Web 主机不得与 M 共用 IP。

内部根证书变更后，新装站点前从 M 更新 W 的 ca.crt 公共副本。已启用站点按各自的 trust.pem 接收更新。W 上的 Usage MySQL 证书通过同一受限通道单独管理，轮换 MySQL 证书不会更换内部根证书。

### 可选的异机 Web 证书接入

默认 `web_trust: []` 适用于同机。独立 Web 主机可承载多个实例，无须登记为 Compute。先按对应组件文档部署服务及本地授权接收端，确保 Web 主机能解析和访问 ID 域名、M 的内部 HTTPS 以及实际需要的回调路径。反代只放行必要的来源和路径。业务数据库、域名与代理配置由各服务自行管理。

1. 在 M 执行 `test -s /etc/cube-links/web || ssh-keygen -q -t ed25519 -N "" -f /etc/cube-links/web`。Web 主机控制台核对 SSH 主机公钥，在 M 的 /etc/cube-links/web-hosts 写入已核实的 known_hosts 条目，条目使用与 host 完全一致的域名或 IP，非默认端口使用 [host]:端口。仅将 web.pub 和 /root/lab/ca.crt 公共部分安全复制到 Web 主机。
2. 在异机部署最新版 edge 目录，仅用原 receiver.json 运行 install-receiver，更新 Nginx 的 module 配置并重载。策略接收端只监听每实例专用的 Unix Socket。以 root 在该机执行 `bash edge/install-web-trust "$SITE" "$CONTAINER" ca.crt web.pub "$ID"`。SITE 为门户分配的实例 ID，CONTAINER 为该实例唯一的业务容器名，ID 为认证域名（不带协议）。该机需有 Debian ca-certificates、Python 3、python3-yaml、python3-cryptography、OpenSSH、Docker 和 systemd。安装器添加受限的 SSH 命令，保留原有维护通道。
3. 将业务容器的 /cube.crt 只读绑定源改为 `/etc/cube-edge/${SITE}/trust.pem`，按组件文档重新创建该容器。每个实例独立挂载。证书包包含启用的 Debian Mozilla 公共根及 Cube 内部根，不会修改全机信任。若另有组织私有 CA，先评估并扩展证书包来源。
4. 在 M 的 Portal config.yaml 填写如下映射，重新渲染，将生成的 web-trust.json 以 0600 安装到 /etc/cube-policy/web-trust.json。配置应与已启用的 Web 实例一一对应。移回本机后删除对应行并重新安装映射。

```yaml
web_trust:
  - site: ai0123456789abcdef0123
    host: ai.internal.example.org
    port: 22
  - site: usage0123456789abcdef0123
    host: usage.internal.example.org
    port: 22
```

完成一次性接入后从门户操作轮换。查看“验证与分发回执”，核对预检、双根和提交阶段的摘要。每次分发会重启指定容器与实例接收服务。SSH 端口无须对公网开放。数据库与 W 分离、非标准授权接收端或自定义证书挂载需要另行适配。

### 异机 Usage MySQL 证书验收

1. 按 Usage 手册完成 W 上的 Web 接入、集群初始化和数据库实例绑定。一个站点使用一个独立父目录，接入目录与 cluster 同级。M 上第 3 节已安装 policy 下的 Python 和前端文件。W 上的 install-receiver 会随 Usage 安装 site_keys.py 和 mysql_tls.py，install-web-trust 负责受限命令。已有部署应同步更新 M、W 两端，在 W 安装 Debian 13 的 python3-cryptography 并重跑上述两个安装步骤。无需开放数据库端口。
2. 核对 cluster/.env 的 CUBE_INSTANCE_UUID、ADM_ETC 和 ADM_DB_DATA。受限命令按已登记的站点 ID 和完整 UUID 核验接入文件、运行中数据库的真实挂载，以及数据库中的实例密钥验证值。证书列表只返回公有证书。只有超级管理员明确查看或下载私钥时才请求对应密钥。凭据和数据库不匹配时先检查该站点的原始配置与备份。
3. 在证书管理按 UUID 找到目标台账，记录 CA、服务端和客户端的指纹。任选一张发起轮换。三张证书同时更新，有效期十年。通过 ALTER INSTANCE RELOAD TLS 加载，使用台账报表账号和新客户端证书建立校验 CA 的 TCP 连接，执行节点查询并核对加密套件、服务端到期时间及三张证书指纹。已启用站点还要通过业务和 OIDC 检查。检查分发回执、导出结果，并确认其他台账的指纹不变。
4. 到期提醒沿用门户的 SMTP 和超级管理员收件人。在到期前 180、90、30、7、1 天及过期时分别提醒一次。异机提醒按站点、证书、指纹和收件人去重。站点不可达时无法读取有效期，请先恢复信任通道。
5. 提交前失败会恢复原来的六份证书和密钥文件并重新验证 TLS。已作出提交决定但回执丢失时只重试确认。若显示等待恢复，保留 M 的 /root/lab/cert-rollback.json 和 W 的 /etc/cube-edge/站点ID/mysql-rollback.json。W 的恢复文件含私钥，仅供 root 使用。恢复原实例、挂载和通信后，在 M 执行 `systemctl start cube-cert.service` 或等待定时任务，核对回执后再进行下一项操作。不要在等待恢复时替换实例或改动原文件。

## 账号、密钥和地址维护

新建成员用户名完整匹配 `[a-z][a-z0-9_-]{1,30}`，保留 cube_、cube-、authentik- 前缀。服务账号和普通账号分开。首装完成后建议再授予一名可信成员超级管理员，在另一个浏览器核对授权管理、身份源和独立登录。禁止通过直接授权、角色、继承和全局规则撤销自己的超级管理员身份。另一名超级管理员可以停用和重新启用初始账号，不能将其归档。停用会中止其会话。授权保存前核对最终生效预览的人员、应用、原值和新值。进程与连接数来自最近 20 秒的计算节点采样，未知不能按零处理。

### 参考部署的凭据轮换

保留本地应急通道，先完成在途操作。按以下范围分别执行，每次等上一笔完成。服务重启可能短时断连。

| 入口 | 操作及核验 |
|---|---|
| 授权管理 → 证书管理 | 目录查询、组同步、统一退出、门户 OIDC、LDAP、节点受限 SSH 私钥。只有超级管理员可显式查看和下载。核对新指纹、记录及回执，另开浏览器登录。LDAP 和 SSH 要求所有在用计算节点在线，受限 SSH 使用登记的主机公钥。 |
| 应用管理 → 维护 → 轮换接入密钥 | 已部署的 Web 实例更新本实例凭据并重建相应容器。检查接收端与关联服务，启用后验证 SSO 和退出。待启用的新应用和通用 OIDC 需手动取用新配置。BMC 需手工填入设备。 |
| 应用管理 → 计算节点接入 → 进入维护 → 轮换通信与采集凭据 | 更新推送密钥和节点令牌，有本地托管采集配置时一并轮换转发和数据库凭据。核对维护事件，重新启用后检查回执与台账时间。 |

参考路径下的当前值以 /root/lab/guard、reader.secret、reader、portal.secret、/etc/cube-links 和各站点运行目录为准。不要用旧引导配置回灌。旧版升级需先协调目录中服务账号和令牌名称、LDAP 授权表达式、所有节点的 SSSD 绑定 DN 和查询过滤器。不要重跑目录初始化覆盖现网。同步更新 SSO 的 slo/server.py、Portal 的 policy、enforce、edge、bindings 以及证书单元。各 Web 接收端按自身部署文档重新运行 install-receiver，异机重装 install-web-trust。部署后执行 systemctl daemon-reload，重启 cube-policy、cube-delivery、cube-slo，并检查 cube-roles。重打计算节点接入包，更新在用节点上的受限命令和会话采样器。参考目录以外的密钥副本由运维单独更新。

### 固定域名下更换 IP

生产环境保持 management、id、portal、各站点和计算节点 的内网名称不变。所有 DNS 记录各自只返回一个 IPv4。域名和业务实例不换，保留原认证签发者、登录回调和 SSH 主机密钥。第 3 节已安装管理机的地址检查服务，计算节点随接入包安装。运行配置为 /etc/cube-addresses.yaml，默认只有 management 字段，值为完整管理域名。管理机从登记清单读取每台计算节点的名称。

1. 预留维护窗口，确认没有正在进行的接入或轮换，保留本地应急入口。切换前降低 DNS TTL。已有 IP 直连或旧版自动写入的 hosts 会遮蔽解析，请检查 /etc/hosts 中的旧记录及 Cube enrollment 标记。开发环境可逐台编辑 hosts 来模拟 DNS。
2. 同机换地址时修改网卡 IP，并同步更新指向该机器的所有内网 A 记录。更新管理机时包括管理名、ID、门户和同机业务名。更新计算节点时按接入页展示的 serverN 全名操作，地址须在原接入网段内。确认各端解析到新地址。服务不修改网卡、DNS 或 hosts。
3. cube-addresses.timer 在开机后启动，每次结束约一分钟后重查。可用 `systemctl start cube-addresses.service` 立即触发。解析尚未更新时，旧配置继续保留，连接可能暂时中断。M 换地址时先让 M 加载新地址，再核对节点。计算节点换地址时，M 先用登记主机公钥验证，再更新来源限制和清单。地址不变时不会重启业务。
4. 管理机自动更新参考布局中的监听、LDAP、内网 TLS、接入包和本机业务容器映射。会重新加载 Nginx、重建受影响的服务容器。管理机备份在 /var/lib/cube-addresses 下，计算节点在 /var/backups/cube-addresses 下，含敏感文件，仅限 root。查看 `journalctl -u cube-addresses -n 40`，核对 `nginx -t`、证书 SAN、LDAP、SSH、统一退出及采集时间。异常时恢复旧地址和解析，检查日志后再触发。
5. 异机 Web 使用独立稳定域名。首次在业务主机执行 `bash edge/install-addresses web "$MGMT" "$M" "$ID" "$WEB_HOST" "$WEB_IP"`，后两个参数为该机完整内网域名与本机原 IPv4。业务机运行配置多一个 web 字段。M 的 web_trust.host 和 SSH 主机公钥条目都使用其域名。远端按实际地址维护管理端允许的来源及独立防火墙。独立 Web 和计算节点各自使用专用机器。

本流程面向同一网段、同一主机和参考目录结构。IP 模式需手工修改受影响机器的 /etc/cube-addresses.yaml。重装或替换节点须新登记。认证域名、业务域名、外部防火墙和路由器、BMC 固件中的 RADIUS 目标、第三方代理及自定义容器不会随 DNS 自动重配。

### 已安装的 IP 通道改用域名

1. 先在所有机器配置管理内网域名和计算节点域名。核对解析结果及现有 SSH 主机指纹。更新 SSO 的 bootstrap/pki.py，从门户轮换内部服务 TLS，使 SAN 包含管理内网域名。按第 3 节增加独立内网虚拟主机。保留原 IP 上报入口对旧节点的访问，直至所有节点升级，确认无 IP 模式节点后可收紧至本机。
2. 确认没有接入、轮换及失败待处理的节点。按升级章节更新 M 的程序和接入包，执行 `python3 -I /usr/local/lib/cube-policy/provision.py --refresh-host-keys`，从登记公钥刷新受限 SSH 通道。异机 Web 同步替换 web_trust 和 web-hosts 的目标名称。
3. 逐节点更新受限命令、cube-agent.py、connections.py 和 cube-forward.service。将 /etc/cube-push/hosts 和已安装采集器的 /etc/adm-accounting/hosts 内的目标改为管理内网域名，保留原公钥，非默认端口使用 [域名]:端口。执行 systemctl daemon-reload 并重启对应单元，逐台核对会话上报、策略和采集。
4. 每个业务实例把 access.json 内 receiver.logout、receiver.json 和 /etc/cube-edge/实例ID/config 中的 logout 更新为 `https://管理内网域名/edge-end`，保留其余配置和独立监听端口。重启对应 cube-edge-实例ID 并核对统一退出。

5. 重新渲染时将 Portal 和 Compute 的 site.transport 设为 dns。复制本版 edge 和 management 目录，使用第 3 节的 install-addresses 命令启用 M 的检查。已有计算节点按 Compute 升级章节操作。切换前用 getent ahostsv4 确认管理及各计算节点的完整名称。

### 维护与用户撤权

更新 Portal 的 engine.py、cube-roles.py、cube-hub.py、cube-edge.py 及每个接收端的 replica.py，重启对应服务，并同步更新 Ayakaleaf Web 镜像。先更新各端程序和管理侧授权投影，等首个正常授权快照生效，再开始维护。旧版本已作废的令牌须重新生成。

实例维护时临时拒绝用户请求，保留仍有授权用户的 AI Key 和 Git Token。禁用账号或撤销用户的实例使用权则令旧凭据失效。门户在本地授权记录中保存撤权时间，即使用户在维护中失去并重新获得授权，恢复后也不能继续使用旧凭据。不要将实例停用当作普通轮换操作。

## 实例 UUID 和已有部署升级

1. SSO 先按其部署手册登记并验证身份。Portal 首装前按需填写 `instances.management` 和 `instances.portal`，留空自动分配。管理机、SSO 和 Portal 同机时仍各自占一个 UUID。IAM 超级管理员在应用管理和计算节点接入中可以按完整 UUID 搜索，复制后与部署端核对。管理节点使用基础设施卡片中的标识。
2. 新建应用或节点时可填写未使用的 UUID。已退役记录永久保留，不能复用旧 UUID。恢复原业务实例须提供原数据库、应用接入配置和原安装密钥，计算节点恢复须验证原有客户端凭据和主机密钥。正式归档后应走新登记，独立核对全局授权和未来节点规则。
3. 旧版升级前暂停策略编辑，确认没有待生效版本。备份 cube_portal、受管站点数据、原配置和凭据。保留原 registered.json 以及当前运行的节点目录。使用原配置将新源码渲染至新目录，按前文更新 cube-portal。以下迁移从已登记节点和当前策略中的模块记录回填 UUID。缺失或重复时先核查原始登记，禁止按名称或 IP 猜测。全新部署已包括这些步骤。

```bash
set -euo pipefail
cd /root/lab
for s in enroll instances; do
  runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 cube_portal <"cube-portal/database/$s.sql"
done
python3 cube-portal/database/identity.py --init
python3 cube-portal/database/identity.py
```

4. 保管 guard/installation.key 和 auth/cube-instance.json。日常核对只运行不带 --init 的命令。原密钥与库不匹配时停止操作。按第 3 节同步更新 policy、管理页面、身份关联、地址刷新、投影及推送程序。先部署登记接口，再按 Compute 手册核对存量节点标记。升级 Usage、AI、Ayakaleaf 时分别按对应 Deploy.md 接管已核实的业务库，接收端和身份关联服务需与门户同步更新。不要以示例文件覆盖现场密钥。
5. 旧站点先按门户核对 access.json 中的 instance、client_id 和原有凭据。对每个已核实的目录在应用机执行 `python3 /root/lab/edge/upgrade-instance /root/lab/ai`（按实际路径替换脚本和应用目录）。它会核对站点目录和接收端凭据，补齐接收端 UUID。若发现不符，停止并核对备份。新装无需运行。接收端升级后会拒绝不含实例标识的旧快照。
6. 重启 cube-policy、cube-delivery、各站点接收端和节点代理，先执行 `systemctl start cube-roles` 再执行 `systemctl restart cube-push`，确保相同策略版本也能收到新格式快照。检查三类标识是否一致，包括 IAM 列表、应用接入配置的 instance，以及各节点 /etc/cube-node-uuid。复查台账授权范围回执、采集时间及导出数据。

## 多网卡访问

在支持 IPv6 的管理机上渲染 SSO 配置，Portal 和 ID 复用同一个浏览器入口配置。两个域名都应有正确的 A 和 AAAA 记录。回调 URL 沿用原 HTTPS 域名。用 `curl -4` 和 `curl -6` 分别核对登录页和回跳，IPv6 直连 `/join/install.py` 和 `/cube-toolkit/` 必须被拒绝。升级时同步更新管理端程序及接入包，确保机器间请求仍通过 IPv4 发起。

直连 SSH 复用系统 sshd 和同一套 PAM 规则。安装不会改写原有监听范围。需要双栈时，先在受信网段分别放行 IPv4、IPv6，再用 `sshd -T | grep -E '^(addressfamily|listenaddress) '` 检查配置，`ss -lntp` 核对实际监听。保留控制台，分别用 `ssh -4`、`ssh -6` 验证授权成功和无授权拒绝。地址变化后重新测试。Tunnel 专用 sshd 保持监听 127.0.0.1，禁止把 2222 暴露给主机网络。LDAPS、策略下发和注册仍需内网 IPv4。

参考部署使用同版本 SSO 的 id.template 和 /etc/nginx/cube-web.inc。首次启用前在主机或上游防火墙仅允许校园网和受信任的虚拟网络访问 TCP 443。按实际入站接口和地址段配置，禁止公网直接访问源站。通配监听本身不执行 Cloudflare Access 检查。公网仍经 Tunnel 进入 127.0.0.1:8443。

已有同机站点在维护窗口执行下列命令。先更新 cube-sso/bootstrap。每个 --app 参数是 /root/lab 下的实例目录名，按实际情况增删。异机 Web 在对应服务器将首个参数设为业务内网 IPv4，仅传本机的 --app。脚本仅处理参考布局，遇到自定义站点时先核对实际配置。

```bash
cd /root/lab
source ./site
python3 cube-sso/bootstrap/web_listeners.py "$M" --id "$ID" --portal "$PORTAL" --app ai --app usage --app ov
```

仅在用户终端将 ID、门户和各业务域名解析到相应机器的虚拟 IP。保留服务器间管理域名的内网解析。用相同域名分别经两张网卡登录和退出，核对虚拟网入口拒绝 /join/、/cube-toolkit/、/cube-node/、/cube-module/、/edge-end 和 /internal/，管理内网采集与登记仍可用。换 IP 后核对各站点中显式 listen 和 cube_lan_address 都指向新地址。手工生成公网配置时禁止复制 cube-web.inc 到 Tunnel 站点。

## 手动接入异机 Usage 的采集凭据与来源地址

首次使用前，在每台 Usage 主机 W 上按前文安装受限 Web 信任通道，并更新同版的 `edge/site_keys.py` 和 Usage 的 `cluster/scripts/node_lifecycle.py`。管理机 M 安装对应版本的 `policy/node_change.py`、`policy/web_trust.py` 及 `management/node_addresses.py`，在 web_trust 中登记每个异机台账实例，核对 W 的 SSH 主机密钥。仅安装 Web 接收端不足以更新 W 的转发账号。保持所有登记的台账可达。

- 在门户对计算节点进入维护后轮换通信及采集凭据。M 按台账实例和节点 UUID 核对各站点的采集清单。一个节点只有一条采集写入通道，重复配置会使预检失败。展示或授权范围不能证明节点实际向哪个站点写入。
- 计算节点换 IP 时，按地址维护流程更新解析。M 校验原 SSH 主机密钥，再更新本机授权和 W 上相应转发账号的 `from=` 与节点清单。检查 `journalctl -u cube-addresses`、新来源连接和最新台账采样。
- 轮换失败后保留 M 的 `/root/lab/rotate-cN.json` 和 W 的 `cN/secrets/writer-change.json`。恢复连接后在门户重试，先回退未提交操作。已提交但清理回执缺失时，后台会继续确认。地址更新失败时，先确认各节点与 W 均可达，再重试 `cube-addresses.service` 并复核来源。不要手动清除未完成的事务文件。

## 旧门户升级接入接口

1. 旧管理机先备份数据库和站点配置，确认接入与证书任务已结束。使用原配置重新渲染，按 UUID 升级步骤依次重跑 `database/enroll.sql`、`database/instances.sql`。按首次安装步骤检查 `/etc/cube-links/toolkit-web.pub`（手动接入继续使用 `web.pub`）、`/root/lab/ca.crt`，不要替换已有密钥。同步安装全部 policy Python 文件、控制台静态资源与 `cube-policy.service`，执行 `systemctl daemon-reload && systemctl restart cube-policy`。
2. 只在内网 Portal 域名的 HTTPS server 中加入上文 `/cube-toolkit/`，将 M 和 LAN 替换成实际地址，额外 Web 主机逐一放行真实来源 IP，保留最后的 deny all。同步维护 internal.template、guard/internal.conf 和 /etc/nginx/conf.d/internal.conf，执行 `nginx -t && systemctl reload nginx`。计算节点仍走 /join/，先安装 Compute 接入包，确保 cube-policy 可读 `/usr/local/share/cube-join/install.py`。
3. 确认门户能登记业务实例。选择“手动接入配置”，按服务手册保存本站 JSON，并配置 SSH 信任。手动部署使用本机生成的 `web` 密钥。服务单元另行读取的 `toolkit-web.pub` 用于接入接口，按上文在管理机生成。
4. 检查策略回执并验证授权和业务数据。强制解除只影响门户记录，原主机上的服务和数据须由管理员单独处理。

### Overleaf 存量账号

管理端和 Overleaf 实例须使用同版 Portal 的策略服务、身份关联桥和 `edge/binding-site` 镜像。手工升级请在门户数据库以表所有者执行 `GRANT DELETE ON public.link_pending TO "cube-policy";`，使站点回执与策略发布在同一数据库事务内完成交接。仅在两端更新后开放关联操作。

超级管理员在「身份关联」选择具体实例。关联本地管理员会清除站点本地管理员标记，并在需要时为目标用户授予该实例访问、管理权限。普通账号仍需另行授权。等待策略生效，再用统一登录核对原项目、协作者和角色来源。解绑恢复为本地普通用户，撤回该关联自动迁入的管理权限。保留其他独立授权。详见[迁移与核验步骤](https://github.com/adm-cube-infra/Docs/blob/main/superadmin-guide/identity-mapping.md)。

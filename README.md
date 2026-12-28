# Cube Portal

通过 Toolkit 安装的站点请按[重装恢复清单](https://github.com/adm-cube-infra/Toolkit/blob/main/Recovery.md)手动备份每个实例。管理端与其他主机一起更换 SSH 密钥时，先从受信控制台核对新公钥，再在已恢复的管理端执行 `bin/rekey-hosts`。恢复连接仍需原 UUID、来源 IP 和实例凭据。


[使用 Cube Toolkit 部署](https://github.com/adm-cube-infra/Toolkit/blob/main/Management.md) · [门户接入与移除](https://github.com/adm-cube-infra/Docs/blob/main/deployment/toolkit.md)

超级管理员可预览受影响的账号与节点任务，轮换服务凭据。 详见[部署和维护指南](Deploy.md)。

[部署指南](Deploy.md) · 部署在 SSO 所在主机，内置管理节点身份与策略回执，无需下载 Compute。

## Cube 版本说明

成员可以在个人中心查看已授权的应用和计算节点、管理 SSH 公钥，并分别查看网页与 SSH 会话。管理员分配角色时可以预览最终权限，再跟踪策略从提交到生效的进度。

[Cube SSO](https://github.com/adm-cube-infra/SSO) 负责登录认证，Portal 决定账号可以访问哪些资源。[应用目录](policy/applications.json) 定义初始入口，新增计算节点可在门户登记并通过 [Cube Compute](https://github.com/adm-cube-infra/Compute) 接入。

超级管理员可以在门户轮换内部证书，查看各实例的分发回执和登录、目录、数据库检查结果。OIDC 轮换期间同时发布新旧验签公钥。异机 Web 服务首次接入时，请先按[部署指南](Deploy.md)登记信任分发目标。

## 按实例管理身份和数据

| 管理任务 | 操作与影响 |
| --- | --- |
| 接入站点 | 在应用管理中登记实例，领取该实例配置。AI 和 Overleaf 部署[站点关联服务](edge/binding-site/)，Usage 由 Web 服务提供关联接口 |
| 迁移账号 | IAM 超级管理员选择成员及目标实例，预览后确认。SSH 账号、站点账号和台账记录分别关联。名单变化时刷新后重新核对 |
| 管理 Usage 范围 | 选择指定节点或纳入全部现有及后续计算节点。缩小范围前核对需要清除的授权规则及记录共享 |
| 核验撤权 | 查看各目标的策略回执。已经下发的站点授权由本地副本执行，仍在等待回执的变更需要继续核对 |

已有部署请先阅读[升级说明](Deploy.md#升级实例关联与台账管理范围)，保留实例标识和密钥材料。

## 组件概览

个人中心与 IAM 管理控制台，负责账号、角色、应用授权、会话管理和策略下发。

| 子目录 | 内容 |
|---|---|
| [policy](policy/) | [页面入口](policy/index.html)、[后端](policy/console.py)、[应用目录](policy/applications.json)、[权限计算](policy/engine.py)与事务进度 |
| [bindings](bindings/) | 身份关联、解除与恢复，含各服务和节点的适配程序 |
| [push](push/) | 管理端策略通知、节点连接和回执 |
| [enforce](enforce/) | 受管账号的 Web 授权检查与 POSIX 组同步 |

## 部署配置

使用 Python 3.11 或更高版本和 PyYAML 6。首次配置时在当前仓库运行以下命令。

```sh
python3 -m pip install 'PyYAML>=6,<7'
install -m 600 config.example.yaml config.yaml
```

编辑 [示例](config.example.yaml) 的本地副本 `config.yaml`，然后执行以下检查和生成命令。

```sh
python3 configure.py --check
python3 configure.py
python3 -m unittest test_config
```

配置必须保留示例中的字段。重复键、未知键和非法端口会导致检查失败。生成器读取当前仓库的模板，输出到全新的 `build/`。后续发布可用 `--config 文件路径 --output 新目录`。输出包含部署所需的文件，生成操作不会安装软件、改动在线服务或覆盖旧目录。请使用生成目录中的配置和代码部署。带有密钥的输出目录仅限管理员读取，禁止提交到 Git。

### 门户部署

- `site` 管理双域名，`host_suffix` 可为空。配置 `management`、服务端口和 `portal.enrollment_network`。在门户登记的节点由数据库和运行时的 `registered.json` 管理，升级时保留该文件。
- 将 `domains.env` 和已生成的 `native-admin.json` 放到管理节点的 `/etc/cube-policy/`。按生成的 systemd 单元部署 `policy/`、`push/`、`edge/`、`bindings/` 和 `enforce/`。应用目录随代码生成。后台已有的角色、绑定和用户数据继续由数据库管理。
- `credentials/` 下的 portal、config、smtp、mail-key 和 slo-console 对应 `portal.root/guard/` 下的同名文件。reader 对应 `portal.root/reader`。Cloudflare 的 cloud 和 access 只供相应管理服务的 LoadCredential 读取。未设置的密钥路径沿用目标端已有凭据。未填写发件账号时不会进行 SMTP 登录。
- `portal.dsn` 用于运行时 PostgreSQL 连接，使用 peer 或受保护的客户端凭据。历史迁移工具独立运行。修改边缘接收端地址或端口时，已有 sender 配置也须同步更新。

## 应用与计算节点接入

Portal 和 SSO 部署在管理节点上。初始化目录只包含管理节点和 IAM。配置完成后，超级管理员可以按需添加多个 AI、Overleaf、Usage 或通用 OIDC 实例。同类型应用分别授权，显示名称可以修改，实例标识用于区分凭据、权限和回执。

在应用管理中登记内网地址和可选的公网地址，保存后领取该实例的接入配置。部署接收端时使用独立目录和端口，按 [反向代理示例](edge/module.nginx) 配置回调。保存好管理端的 `/etc/cube-policy/module-key`。Usage 需要单独的 `summary_token`，个人中心按授权读取各实例的用量。公网发布还需要配置对应的 Tunnel 和 Access 策略。

在计算节点接入页面逐台登记，从门户领取安装命令和令牌。节点完成核验后再确认启用。取消接入会撤销 IAM 中的登记，节点侧已安装的组件由运维人员处理。Compute 可以先于 Usage 启用，采集端按需配置。升级保留 PostgreSQL 接入记录和运行时的 `registered.json`。

管理端需要专用 Ed25519 密钥对 `/etc/cube-links/node` 和 `node.pub`。私钥由管理端保管。将渲染后的 `bindings/node.py` 和两个 `cube-links-recover` 单元随 Compute 接入包放入 `bindings/`。新节点认领时提交 SSH 主机公钥，管理端严格核对后再执行关联命令。

## 集成环境

部署前请替换示例地址、域名和节点配置，单独提供密钥、证书与环境变量。跨服务安装脚本和现场运维资料由部署环境单独管理。

相关组件包括 [Usage](https://github.com/adm-cube-infra/Usage/tree/cube-main)、[SSO](https://github.com/adm-cube-infra/SSO)、[Compute](https://github.com/adm-cube-infra/Compute)。

[Cube BMC](https://github.com/adm-cube-infra/BMC) 支持单独登记带外管理设备、生成 RADIUS 配置和按设备授予管理员权限。

### 内部证书管理

超级管理员可在授权管理中查看、下载和轮换内部证书及密钥。门户按证书指纹和接收人记录六个固定到期提醒节点。异机 Usage 可按实例管理 MySQL CA、服务端与客户端证书，三张成组轮换，使用真实 TLS 查询验证结果。安装及校验步骤见 [Deploy.md](Deploy.md#内部证书验收)。

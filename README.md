# Cube Portal

个人中心与 IAM 管理控制台，负责账号、角色、应用授权、会话管理和策略下发。

| 子目录 | 内容 |
|---|---|
| [policy](policy/) | [页面入口](policy/index.html)、[后端](policy/console.py)、[应用目录](policy/applications.json)、[权限计算](policy/engine.py)与事务进度 |
| [bindings](bindings/) | 身份关联、解除与恢复，含各服务和节点的适配程序 |
| [push](push/) | 管理端策略通知、节点连接和回执 |
| [enforce](enforce/) | 受管账号的 Web 授权检查与 POSIX 组同步 |

## 集成环境

部署前请替换示例地址、域名和节点配置，单独提供密钥、证书与环境变量。跨服务安装脚本和现场运维资料由部署环境单独管理。

相关组件包括 [Usage](https://github.com/adm-cube-infra/Usage)、[SSO](https://github.com/adm-cube-infra/SSO)、[Compute](https://github.com/adm-cube-infra/Compute)。

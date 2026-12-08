# 工程约定

更新日期：2026-12-09。

遵循 [StuHelper 根仓工程约定](https://github.com/StuHelper/stuhelper/blob/develop/AGENTS.md)。本模块维护第三方应用、OAuth 授权、令牌、配额、撤回通知与平台审计，独占 `open_platform` PostgreSQL 18 schema。

## 专属边界与约束

- 代码按 `httpapi/ → 模块根包 Service → postgres/` 单向分层；数据层使用 `pgx/v5` + `sqlc` 与标准迁移工具；宿主通过公开接口提供业务事实，平台审计查询使用专用只读身份。
- 令牌发放、刷新、撤销、限流与配额参数全部纳入动态配置中心；含令牌或一次性授权码的接口严格使用 `Cache-Control: no-store`。
- 改接口先改 [OpenAPI](contracts/open-platform.openapi.json)，运行 `make generate` 生成服务端代码并同步 `@stuhelper/sdk`。

## 本地验证

- 正式检查设置 `GOWORK=off`；使用合成账号、令牌及独立运行身份运行 `bash scripts/check-with-postgres.sh` 验证并发、迁移与权限，并在 [module.yaml](module.yaml) 的 `scenario_tests` 登记真实测试函数名。

# 工程约定

更新日期：2026-12-09。

遵循 [StuHelper 根仓工程约定](https://github.com/StuHelper/stuhelper/blob/develop/AGENTS.md)。本模块维护第三方开发者应用、OAuth 授权记录、访问令牌、调用配额、撤回通知与平台审计，独占 `open_platform` PostgreSQL 18 schema。

## 职责与技术约束

- 代码按 `httpapi/ → 根包 Service → postgres/` 单向调用；数据层使用 `pgx/v5` + `sqlc` 与统一迁移工具；业务数据通过宿主注入的公开接口读取，平台审计查询使用专用只读数据库账号。
- 令牌有效期、刷新上限、限流和调用配额统一注册到后台配置中心；涉及访问令牌、刷新令牌或一次性授权码的接口固定返回 `Cache-Control: no-store`。
- 修改接口时先改 [OpenAPI](contracts/open-platform.openapi.json)，运行 `make generate` 生成服务端代码并同步更新 `@stuhelper/sdk`。

## 本地验证

- 正式检查设置 `GOWORK=off`；使用合成账号、令牌及独立运行账号执行 `bash scripts/check-with-postgres.sh` 验证并发、迁移和权限，并在 [module.yaml](module.yaml) 的 `scenario_tests` 登记真实测试函数名。

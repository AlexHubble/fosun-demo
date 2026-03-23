# fosun-demo

用于快速验证复星 UAT / OpenAPI 端点是否可用的最小脚手架。

最新验证结论见 [docs/2026-03-23-uat-validation-summary.md](/Users/xingyongtao/work/hubble/code/ai-trading/fosun-demo/docs/2026-03-23-uat-validation-summary.md)。

## 结构

- `smoke_test.py`: 读取 env 和端点清单，逐个发请求并生成报告。
- `fosun_live_smoke.py`: 基于官方文档和 SDK 行为实现的 live runner，支持 `SessionCreate`、请求签名、交易只读加解密、市场只读探活。
- `endpoints.json`: 端点清单。先从只读接口开始，确认后再开启交易写接口。
- `.env.example`: 本地账号配置模板。
- `auth_hooks/example_auth_hook.py`: 认证/签名扩展示例。
- `reports/`: 每次执行后生成 markdown 和 json 报告。

## 多账号方式

建议为 3 个 UAT 账号分别维护独立 env 文件，例如：

```bash
cp .env.example .env.account1
cp .env.example .env.account2
cp .env.example .env.account3
```

执行时显式指定账号对应的 env 文件：

```bash
python3 smoke_test.py --env-file .env.account1 --list
python3 smoke_test.py --env-file .env.account1 --dry-run
python3 smoke_test.py --env-file .env.account2
python3 smoke_test.py --env-file .env.account3
```

这样不会依赖 `.env` 软链接，也更容易追踪“哪个账号失败”。

## 使用步骤

1. 在 `.env.accountX` 中填入账号级配置，例如 `FOSUN_API_HOST`、`FOSUN_APP_KEY`、`FOSUN_ACCOUNT_ID`。
2. 为每个账号填入：
   `FOSUN_CLIENT_PRIVATE_KEY_FILE`
   `FOSUN_SERVER_PUBLIC_KEY_FILE`
3. 如果只想看请求渲染或维护清单，继续使用 `smoke_test.py`。
4. 如果要真实验证 UAT，只读探活优先使用 `fosun_live_smoke.py`。

## 端点清单建议

建议按下面顺序逐步开启：

1. `connectivity`: 域名、TLS、基础 HTTP 连通性
2. `account_read`: 账户信息、资产、持仓、订单查询
3. `market_data`: 合约、行情、快照
4. `trading_write`: 下单、查单、撤单

每个端点至少记录这些信息：

- `name`
- `category`
- `method`
- `path`
- `requires_auth`
- `required_env`
- `expected_statuses`
- `query` / `body` / `headers`

变量可以在 `endpoints.json` 中用 `{{VARNAME}}` 引用 env 值。

## 常用命令

列出当前启用的端点：

```bash
python3 smoke_test.py --env-file .env.account1 --list
```

用 live runner 验证账号 1 的完整只读链路：

```bash
python3 fosun_live_smoke.py --env-file .env.account1
```

只验证市场只读：

```bash
python3 fosun_live_smoke.py --env-file .env.account1 --suite market
```

验证最小交易闭环：

```bash
python3 fosun_live_smoke.py --env-file .env.account1 --suite trade
```

仍然可以只用 manifest 查看当前端点清单：

```bash
python3 smoke_test.py --env-file .env.account1 --category connectivity --category account_read
```

只验证某个端点：

```bash
python3 smoke_test.py --env-file .env.account1 --endpoint auth_probe
```

先做 dry run，不实际发请求：

```bash
python3 smoke_test.py --env-file .env.account1 --dry-run
```

## 报告

每次执行后都会在 `reports/` 下生成两份文件：

- `YYYYMMDD-HHMMSS-accountX.md`
- `YYYYMMDD-HHMMSS-accountX.json`

`fosun_live_smoke.py` 生成的文件名会额外带 `-live` 后缀，便于和 dry-run / manifest 报告区分。

建议最终按“账号维度 + 端点维度”看结果：

- 哪些端点所有账号都通过
- 哪些端点只在某个账号失败
- 哪些失败是权限问题
- 哪些失败是接口本身不可用

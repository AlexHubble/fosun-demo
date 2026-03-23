# Fosun UAT Validation Summary

Date: 2026-03-23

## Scope

This repository was used to validate Fosun's UAT OpenAPI with three UAT accounts:

- `368522236`
- `368522237`
- `368522238`

The validation covered:

- Auth session creation
- Account read endpoints
- Portfolio read endpoints
- Market read endpoints
- Minimal trade write workflow

## Accounts

All three UAT accounts passed the same validation suites:

| Account | Read-Only Suite | Trade Suite | Result |
| --- | --- | --- | --- |
| `368522236` | `9/9` pass | `6/6` pass | PASS |
| `368522237` | `9/9` pass | `6/6` pass | PASS |
| `368522238` | `9/9` pass | `6/6` pass | PASS |

## Verified Endpoints

Read-only flow:

- `POST /api/v1/auth/SessionCreate`
- `POST /api/v1/account/Accounts`
- `POST /api/v1/portfolio/CashSummary`
- `POST /api/v1/portfolio/Holdings`
- `POST /api/v1/market/secu/quote`
- `POST /api/v1/market/kline`
- `GET /api/v1/market/min`
- `GET /api/v1/market/secu/orderbook`
- `GET /api/v1/market/secu/tick`

Minimal trade workflow:

- `POST /api/v1/trade/BidAskInfo`
- `POST /api/v1/trade/OrderCreate`
- `POST /api/v1/trade/OrderList`
- `POST /api/v1/trade/OrderCancel`
- `POST /api/v1/trade/OrderList`

## Trade Workflow

The trade suite used a guarded minimal UAT order:

- Market: `hk`
- Instrument: `00700` / `hk00700`
- Currency: `HKD`
- Direction: `1` buy
- Order type: `3` limit order
- Quantity: `100`
- Price: `300`

Observed workflow:

1. `BidAskInfo` returned valid lot size and purchase power.
2. `OrderCreate` returned a valid `orderId`.
3. `OrderList` returned the created order.
4. `OrderCancel` succeeded.
5. `OrderList` returned the same order in canceled state.

For account `368522236`, the final successful sample showed:

- Created order status after listing: `20`
- Final order status after cancel and re-list: `70`

This is sufficient to confirm that the UAT write path is usable for end-to-end API verification.

## Notes

- UAT market data endpoints worked with the same signed session flow used by the SDK-compatible runner.
- UAT `OrderList` currently requires both `fromDate` and `toDate`. The runner was updated to always send the current date range for trade verification.
- Raw run reports are generated under local `reports/` but are ignored by git.

## Re-run Commands

Read-only validation:

```bash
python3 fosun_live_smoke.py --env-file .env.account1 --suite full
python3 fosun_live_smoke.py --env-file .env.account2 --suite full
python3 fosun_live_smoke.py --env-file .env.account3 --suite full
```

Trade validation:

```bash
python3 fosun_live_smoke.py --env-file .env.account1 --suite trade
python3 fosun_live_smoke.py --env-file .env.account2 --suite trade
python3 fosun_live_smoke.py --env-file .env.account3 --suite trade
```

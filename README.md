# LLM Gateway

依 [LLM_Gateway_PRD.md](LLM_Gateway_PRD.md) 開發的企業模型閘道：OpenAI Chat Completions 相容 API、逐筆授權與預算預留、一次性子程序解密與推論、獨立監控與撤銷，以及繁體中文管理介面。

**目前狀態：可在本機以模擬上游完整運作，尚不可直接上線。** 真實 GCP、Docker Compose 與企業 SSO 尚未驗證，見[驗收對照表](docs/acceptance.md)。

## 本機啟動

需要 [uv](https://docs.astral.sh/uv/)。不需 Docker，PostgreSQL 會自動內嵌啟動，所有上游與 Google 服務都是本機模擬。

```bash
uv sync
uv run llmgw-dev up
```

- 模型 API：`http://127.0.0.1:8000/v1`
- 管理介面：`http://localhost:8080`（請用 `localhost`，Secure Cookie 才會生效）

啟動後會列出測試帳號與密碼。驗證碼另開終端取得：`uv run llmgw-dev totp admin`。

登入後在「虛擬金鑰」核發一把金鑰，再依「專案與模型」頁的範例呼叫。訊息含 `[[500]]`、`[[slow]]`、`[[drop]]` 等標記時，模擬上游會產生對應故障。

## 測試

```bash
uv run pytest -n 4 --dist loadfile              # 全部，約三分鐘
uv run pytest tests/test_authz.py               # 單一檔案
uv run ruff check src tests
uv run python -m llm_gateway.devtools.bench     # 延遲量測，約一分鐘
```

介面測試使用本機 Chrome，找不到時會略過。`tests/test_linux.py` 只在 Linux 執行，涵蓋鎖頁、socket 對端身分與程序回收，上線前必須在 Linux 跑過。

## 結構

| 路徑 | 內容 |
|---|---|
| `src/llm_gateway/gateway` | A：HTTPS 入口與基本驗證 |
| `src/llm_gateway/proxy` | B：代理管理程序與一次性子程序 |
| `src/llm_gateway/authz` | C：授權、帳本、管理 API、資料庫遷移 |
| `src/llm_gateway/monitor`、`breaker` | D 監控與對帳、E 上游金鑰撤銷 |
| `src/llm_gateway/console`、`cli.py` | F 管理介面、應變 CLI |
| `src/llm_gateway/devtools` | 模擬服務、本機堆疊、量測，不含在正式映像中 |
| `deploy` | Dockerfile、兩台 VM 的 Compose、防火牆與設定範本 |

文件：[架構與威脅模型](docs/architecture.md)、[部署與操作手冊](docs/operations.md)、[用戶端與供應商相容性](docs/compatibility.md)、[驗收對照表](docs/acceptance.md)、[OpenAPI](docs/openapi)、[SBOM](docs/sbom.cdx.json)。

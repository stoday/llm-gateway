# 用戶端與供應商相容性

## 用戶端實測

以本機模擬上游測試，2026-12-29。

| 用戶端 | 版本 | 一般 | 串流 | 空回應 |
|---|---|:-:|:-:|---|
| 直接 HTTP（httpx） | 0.29 | ✓ | ✓ | 回傳空字串 |
| OpenAI Python SDK | 3.76 | ✓ | ✓ | 未測 |
| LangChain ChatOpenAI | 1.8.11 | ✓ | ✓ | 回傳空字串，不重送 |
| Akasha（akasha-terminal） | 1.8.5 | ✓ | ✓ | 拋出 `EmptyResponseError`，不重送 |

LangChain 與 Akasha 的六次操作產生六次上游請求，沒有框架自動重送。測試時設定 `max_retries=0`，使用者也應如此設定，否則每次重試都會另外計費。

重現方式：在獨立環境安裝 `langchain-openai` 與 `akasha-terminal`，再執行

```bash
uv run python tests/compat/run_compat.py <獨立環境的 python>
```

## 支援範圍

端點：`GET /v1/models`、`POST /v1/chat/completions`、`GET /v1/requests/{id}`。其他路徑回 404。

| 欄位 | 說明 |
|---|---|
| `model` | 授權的別名 |
| `messages` | `system`、`user`、`assistant`，內容限字串；`system` 只能在開頭，最後一則須為 `user` |
| `stream`、`stream_options.include_usage` | SSE；`stream_options` 只能搭配串流 |
| `max_tokens`、`max_completion_tokens` | 擇一；省略時用模型預設值 |
| `temperature` | 0 至 2，僅限已驗證支援的模型 |
| `n` | 只接受 1 |

**不支援，送出即回 400，不呼叫上游：** `tools`、`tool_choice`、`functions`、`response_format`、`seed`、`stop`、`top_p`、`logprobs`、`frequency_penalty`、`presence_penalty`、`user`、`metadata`、圖片與音訊內容、`developer` 與 `tool` 角色，以及任何未列出的欄位。

## 新增供應商

多數 OpenAI 相容服務只需設定，不需寫程式：

1. 在 `deploy/vm1/config/endpoints.yaml` 加入端點，經覆核發布。
2. 以目錄檔新增 `provider_profiles`（輸出上限欄位名稱、是否支援串流與用量），`verification` 先填 `isolated_test`。
3. 對實際端點確認：輸出上限有效、用量完整、串流有結束標記、錯誤不洩漏內容。通過後新增 `verified` 版本。
4. 新增費率與模型別名，並在簽署政策的 `approved_models` 加入模型。
5. 以 `llmgw switch-alias` 申請切換，由第二人核准。

第 3 步未通過時，路由不會啟用。

## 原生轉接器例外審查表

只有相容端點確實無法滿足需求時才填寫。首版沒有任何原生轉接器。

| 項目 | 填寫 |
|---|---|
| 供應商、模型、端點與版本 | |
| 相容端點缺少的必要能力 | |
| 重現步驟與實際回應（去識別化） | |
| 已嘗試的設定調整 | |
| 對費用上限、用量或串流的影響 | |
| 開發與長期維護成本 | |
| 契約、安全、用量與斷路測試結果 | |
| 申請人、覆核人、日期 | |
| 結論與重新檢討日期 | |

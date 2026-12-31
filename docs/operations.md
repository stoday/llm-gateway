# 部署與操作手冊

## 上線前必須先解決

1. **D 與 E 的獨立身分。** 一台 GCE VM 只能附掛一個服務帳號，PRD 要求 D（唯讀）與 E（撤銷）身分分離。需準備各自的短期權杖端點，回傳格式同 GCE 中繼資料服務（`access_token`），填入 `monitor.yaml` 與 `breaker.yaml` 的 `token_url`。本專案**未包含**這個元件；防火牆範本會封鎖兩者存取中繼資料服務。
2. **費率與指標標籤。** `inference_methods`、`billing_service_id`、SKU 與費率都要由小額試點實測取得。
3. **效能。** 20 並行的延遲目標在開發機上未達標，見[驗收對照表](acceptance.md)。

## 建置

```bash
docker build -f deploy/Dockerfile \
  --build-arg PYTHON_IMAGE=python:3.13-slim@sha256:<摘要> \
  --build-arg UV_IMAGE=ghcr.io/astral-sh/uv:<版本>@sha256:<摘要> \
  -t <registry>/llm-gateway:<版本> .
```

## 憑證與檔案

使用兩個私有 CA，不可混用。憑證的 CN 就是服務身分。

| CA | 伺服器（SAN `authorization`） | 用戶端 CN |
|---|---|---|
| data-ca | authorization-data | `credential-proxy` |
| admin-ca | authorization-admin | `console`、`monitor`、`cli` |

秘密檔放在 `/etc/llmgw/secrets`，權限 `0400`，由使用它的服務 UID 持有。多個服務共用的 CA 與公鑰可用 `0444`。

| UID | 服務 | | UID | 服務 |
|---|---|---|---|---|
| 10001 | A gateway | | 20002 | D monitoring |
| 10002 | B credential-proxy | | 20003 | E circuit-breaker |
| 10010 | A、B 共用群組 | | 20004 | F admin-console |
| 20001 | C authorization | | 20005 / 999 | 遷移 / PostgreSQL |

主機目錄：

```bash
# VM 1
install -d -o 10002 -g 10010 -m 2750 /srv/llmgw/run
# VM 2
install -d -o 999 -g 999 -m 0700 /srv/llmgw/postgres
install -d -o 20001 -g 20001 -m 0700 /srv/llmgw/audit
```

`*_dsn` 檔內容為 PostgreSQL 連線字串，主機名稱用 `postgres`，角色分別是 `gw_authz`、`gw_monitor`、`gw_breaker`。

## 發布硬性政策

簽署私鑰只放在獨立的發布環境，不可放到兩台 VM。

```bash
llmgw-policy keygen --private policy.key --public policy.pub     # 只做一次
llmgw-policy diff 現行.yaml 新版.yaml                              # 給第二人覆核
llmgw-policy sign security_policy.yaml --private policy.key
llmgw-policy verify security_policy.yaml --public policy.pub
```

每次都要遞增 `version`，舊版本會被拒絕。放到 VM 2 時**先換簽章檔，再換政策檔**，兩者都用同目錄內的 `mv` 原子替換。目錄為 `root:root 0755`，檔案為 `0444`。C 與 D 都讀到同一版本後才會恢復付費請求，過程中會短暫拒絕。

範例見 `src/llm_gateway/devtools/dev_policy.yaml`，數值需自行決定。專案管理者可單獨把額度調到硬上限，因此硬上限應設為可承受的最大損失。

**從沒有每小時上限的版本升級**：`global_limits`、`provider_limits`、`project_limits`、`credential_limits` 與每個 `project_overrides` 都必須新增 `hourly_microusd`，遞增 `version` 後重新簽署，並與新版程式同時發布。缺少此欄位的政策會被拒絕，付費請求隨之停止。資料庫則照常執行 `migrate`。

## 調整額度

額度在硬上限內可由專案管理者直接調降或放寬，立即生效。外部用量未驗證時只能調降。每小時金額以最近 60 分鐘滾動計算，不在整點重設。

```bash
llmgw set-quota research --hourly 5 --daily 20 --reason …          # 專案
llmgw issue-key research 名稱 --hourly 1 --daily 5                 # 核發時設定
llmgw set-key-limits vk_… --hourly 0.5 --reason …                 # 調整既有金鑰
```

## 首次啟動

```bash
# VM 2：先設定 .env（映像、IP、OIDC、告警網址）
VM1_PRIVATE_IP=… MGMT_CIDR=… sh firewall.sh
docker compose up -d postgres
docker compose --profile ops run --rm migrate
docker compose --profile ops run --rm migrate python -m llm_gateway.authz.catalog /app/catalog/catalog.yaml
docker compose up -d
# VM 1
VM2_PRIVATE_IP=… sh firewall.sh
docker compose up -d
```

目錄檔定義專案、使用者、費率、供應商能力與模型別名，格式見 `dev_catalog.yaml`。使用者以 `oidc_subject` 對應 SSO 帳號。防火牆規則需設定為開機時套用，雲端防火牆也要設同樣限制。

BigQuery 帳務檢視表須提供分區欄位。資料集不在 US／EU 多區域時，`monitor.yaml` 要加上 `bigquery_location`：

```sql
CREATE VIEW `專案.billing.gateway_view` AS
SELECT _PARTITIONTIME AS partition_time, usage_start_time, export_time,
       project, service, sku, currency, cost, credits
FROM `專案.billing.gcp_billing_export_v1_帳戶`;
```

管理介面「政策與系統」的「GCP 與帳單」會顯示 D 目前使用的專案、檢視表、最後成功時間與錯誤原因，僅全域範圍的帳號可見。值班人員可按「測試連線」，檢查身分、Cloud Monitoring 與檢視表，不產生查詢費用。設定只能由受控發布流程修改。`monitor.yaml` 有空白或 `CHANGE_ME` 時，正式環境的 D 會拒絕啟動。

## 本機接真實 GCP（小額試點）

用來確認帳單抓得到，並取得 `billing_service_id`、`inference_methods` 與 SKU。請使用**沒有其他用途的專案**，否則其他應用的呼叫會被判定為金鑰盜用並停用服務。

需要的權限：推論專案的 `roles/monitoring.viewer`、查詢專案的 `roles/bigquery.jobUser`、帳單檢視表所在資料集的 `roles/bigquery.dataViewer`。

```bash
gcloud auth login
uv run llmgw-dev gcp --project <推論專案> --billing-view <專案.資料集.檢視表>   # 檢查並提示缺少的設定
uv run llmgw-dev gcp --model <模型> --input-price <費率> --output-price <費率>   # 美元／每百萬 Token，以官方定價為準
uv run llmgw-dev up --gcp                                                      # 隱藏輸入測試用 Gemini API 金鑰
uv run llmgw-dev totp admin --gcp
uv run llmgw-dev gcp                                                           # 送出請求後，列出方法、服務 ID 與 SKU
```

設定會累積在 `.dev/gcp.yaml`，不含秘密；資料放在 `.dev/gcp/`，與模擬環境分開。硬上限固定為每日 US$1、每月 US$5。**KMS 與上游撤銷仍是模擬**：能讀取 `.dev/gcp/` 的人就能還原金鑰，發現外部使用時只會停用 Gateway，不會撤銷 Google 端的金鑰。

## CLI

F 停機時的應變管道。需要 CN 為 `cli` 的憑證，並從 VM 2 的 control 網路執行，因為 8444 不對外發布。

```bash
export LLMGW_ADMIN_URL=https://authorization:8444
export LLMGW_TLS_CERT=… LLMGW_TLS_KEY=… LLMGW_TLS_CA=…
llmgw login <帳號>
llmgw --help
```

密碼、驗證碼與上游金鑰只從隱藏輸入讀取，不接受命令列參數。CLI 目前只支援本機帳號登入；正式環境若停用本機登入，需另備應變帳號並在 C 設定 `LOCAL_LOGIN=enabled`。

## 輪替上游金鑰

1. 在 Google 建立新金鑰，加入 `breaker.yaml` 的 `approved_keys`，重啟 E。
2. `llmgw import-secret gemini gemini-openai-v1beta 2 --kms-key … --external-key-name …`。金鑰在匯入端加密，C 只收到密文。
3. `llmgw activate-secret gemini-v2 --reason …`，由第二人 `llmgw approve <編號>`。
4. 確認新版可用後，`llmgw revoke-upstream gemini-v1 --reason …`。虛擬金鑰不需重發。

## 疑似外洩或盜用

1. **先止血**：介面「事件與止損」或 `llmgw suspend provider gemini --reason …`。這只擋住經過 Gateway 的請求。
2. **撤銷上游金鑰**：`llmgw revoke-upstream gemini-v1 --reason …`。
3. 在事件中確認狀態為**已驗證失效**。若顯示撤銷失敗，立刻到 Google Cloud 主控台手動刪除金鑰。
4. 依上一節啟用新金鑰。
5. 申請解除停用，由第二人核准。外洩的金鑰未確認失效、監控失聯或外部用量未驗證時，系統會拒絕解除。
6. 填寫處理結果並結案。

VM 2 停機時無法自動撤銷，請直接到 Google Cloud 主控台處理。

## 硬碟、快照或備份外洩

適用於 VM 磁碟、磁碟快照、`/etc/llmgw/secrets` 或資料庫備份被複製。**若不能排除主機在執行中遭入侵，先依上一節撤銷上游金鑰**，因為執行中的 VM 可以使用自己的身分呼叫 KMS。

### 要更換什麼

| 外洩位置 | 內容 | 處理 |
|---|---|---|
| VM 1 | `credential-proxy.key` | **必換**，連同 data-ca 一起重建 |
| VM 1 | `entry.key`（對外 HTTPS） | **必換**，並向簽發單位撤銷舊憑證 |
| VM 2 | `pg_owner_password`、`owner_dsn` | **必換** |
| VM 2 | `authz_password`、`monitor_password`、`breaker_password` 與對應的 `*_dsn` | **必換** |
| VM 2 | `authorization-data.key` | **必換**，連同 data-ca 一起重建 |
| VM 2 | `authorization-admin.key`、`monitor.key`、`console.key`，以及 `cli` 憑證的私鑰 | **必換**，連同 admin-ca 一起重建 |
| VM 2 | `console-https.key` | **必換**，並向簽發單位撤銷舊憑證 |
| VM 2 | `oidc_client_secret` | **必換**，在身分提供者重新產生並停用舊值 |
| VM 2 | `.env` 的 `ALERT_WEBHOOK_URL` | 網址本身含權杖時**必換** |
| 資料庫或備份 | 本機帳號的 TOTP 種子（明文）與密碼雜湊 | 有使用本機帳號時**必換** |
| 資料庫或備份 | 上游金鑰密文 | 沒有 KMS 權限無法解開。先查 KMS 的解密紀錄，有不明的解密，或無法確認時就輪替。Google 預設不記錄解密，須**事先**啟用 Cloud KMS 的資料存取稽核紀錄 |

不需更換：虛擬金鑰（只存 256 位元亂數的摘要）、登入工作階段（只存摘要且短時間失效）、`policy.pub`，以及 `monitor.yaml`、`breaker.yaml`、`endpoints.yaml`（不含秘密，但會透露專案與資源名稱）。

政策簽署私鑰與 CA 私鑰不應放在兩台 VM。若它們也外洩，須重建 CA；簽署金鑰則重新執行 `llmgw-policy keygen`，更換 `policy.pub`，並以更高的 `version` 重新簽署政策。

資料庫不存對話內容，但含使用者名稱、專案、用量與稽核紀錄，請依公司的資料外洩規定通報。

### 更換步驟

更換期間付費請求會中斷，請安排在同一個維護時段內完成。

1. **阻斷來源**：保留證據，移除不明的快照與存取權限，並查看 Google Cloud 稽核紀錄，確認外洩範圍與時間。
2. **停止入口**：在 VM 1 執行 `docker compose down`。
3. **更換資料庫擁有者密碼**：在 VM 2 執行下列指令，新密碼只會以隱藏方式輸入。完成後更新 `pg_owner_password` 與 `owner_dsn`。只改檔案不會生效，因為前者只在資料庫首次建立時使用。

   ```bash
   docker compose exec postgres psql -U llmgw_owner -d llmgw -c '\password llmgw_owner'
   ```

4. **更換服務的資料庫密碼**：更新三個 `*_password` 與對應的 `*_dsn`，再執行遷移工作。即使沒有新的遷移，它也會套用新密碼。

   ```bash
   docker compose --profile ops run --rm migrate
   ```

5. **重建兩個私有 CA 與所有服務憑證**：依「憑證與檔案」一節重新簽發，並替換兩台 VM 上的 `data-ca.crt`、`admin-ca.crt`。**只重發服務憑證不夠**：系統不檢查撤銷清單，舊 CA 仍受信任時，外洩的憑證到期前都能使用。
6. **更換其餘秘密**：對外 HTTPS 憑證、SSO 密鑰與告警網址。新檔案維持 `0400` 及原本的擁有者。
7. **處理本機帳號**：目前沒有重設指令。以資料庫擁有者身分停用帳號，或更新 `password_hash` 與 `totp_secret`。

   ```sql
   UPDATE users SET disabled = true WHERE totp_secret IS NOT NULL;
   ```

8. **重建容器**：先在 VM 2，再到 VM 1 執行 `docker compose up -d --force-recreate`。
9. **確認結果**：
   - `llmgw status` 顯示付費推論允許，且介面「政策與系統」的 D、E 狀態正常。
   - 用舊的 `cli` 憑證連線會被拒絕。
   - 用舊的資料庫密碼登入會失敗。
   - 查看稽核紀錄，確認外洩期間沒有不明的金鑰核發、額度變更或核准。
10. **清理**：刪除含有舊秘密的檔案與不再需要的快照。舊備份要保留時，須限制存取；日後還原會一併還原本機帳號的舊密碼雜湊與 TOTP 種子，須重做步驟 7。

本機 `up --gcp` 環境的 `.dev/gcp/` 外洩時，請**直接到 Google Cloud 刪除該測試金鑰**，因為它的 KMS 是模擬的，金鑰可被還原。

## 常見狀況

| 現象或錯誤代碼 | 處理 |
|---|---|
| `monitor_unavailable`、`monitor_lagging` | 檢查 D 的狀態與日誌。恢復後自動放行 |
| `policy_version_mismatch` | C、D 讀到不同版本，確認政策檔掛載與替換是否完成 |
| `policy_*` 其他代碼 | 重新發布有效政策，不可手動修改檔案 |
| `kms_unavailable` | 檢查 KMS 權限與 B 的權杖端點 |
| `capacity_exceeded` | 子程序已滿。調高 `MAX_WORKERS` 前先確認 CPU、記憶體與 PID 上限 |
| 待對帳請求 | 查供應商紀錄後補登用量，由第二人核准。查明前預留會持續占用額度 |
| B 無法啟動，出現 `mlock` | 檢查 `memlock` 上限 |

## 備份與還原

每日備份 PostgreSQL（`pg_dump`）並另存到 VM 2 之外，稽核匯出檔也一併歸檔。還原後在開放流量前：

1. 確認已撤銷的上游金鑰仍為撤銷狀態。備份時間早於撤銷時，須重新執行撤銷。
2. 重新撤銷備份之後才撤銷的虛擬金鑰。
3. 重跑對帳，補上備份之後的費用差額。

# 技術測試報告：主題 8 — 檢查 AI 報告的證據 (Wazuh AI Evidence Verifier)

## 1. 資安問題與情資來源 (Problem & Threat Intelligence)

### 1.1 欲解決的資安問題
在 SOC 日常維運中，導入生成式 AI（LLM）彙整 Wazuh 告警並撰寫事件研判摘要時，模型常出現「幻覺（Hallucination）」或「上下文混淆（Context Mixing）」：例如依據前序時間戳推算並捏造不存在的事件 ID、將 `SRV01` 的檔案操作誤植為 `WS01`、或時間戳記抄錄偏差。若分析師未經回查便直接採信 AI 摘要，將導致誤判攻擊範圍或隔離錯誤主機。本專案建立一套可離線重跑的 Python 自動化驗證工具（`src/verify_ai_evidence.py`），交叉比對 AI 報告引用的 `Event ID`、`主機名稱` 與 `時間戳記` 是否與 Wazuh 原始告警一致。

* **預期證據位置**：預期可在 Wazuh 原始告警日誌（`data/sample_alerts.json`）的 `id`（事件編號）、`agent.name`（主機名稱 `WS01`/`SRV01`）與 `timestamp`（事件時間）三個原始欄位中，找到與 AI 報告完全一致的對應紀錄。

### 1.2 情資出處與正常行為排除
* **情資出處**：
  1. **MITRE ATT&CK v16 (2024-10) — T1552.003 (Unsecured Credentials: Bash History) & T1021.004 (Remote Services: SSH)**：參考課程 `ain_rules.xml`（規則 `100110`、`100111`），攻擊者於工作站 `WS01` 搜尋 `.bash_history` 與腳本中的明碼密碼，並透過 `sshpass` 橫向移動登入伺服器 `SRV01`。
  2. **MITRE ATT&CK v16 (2024-10) — T1560.001 (Archive Collected Data) & T1048.003 (Exfiltration Over Alternative Protocol)**：參考 `ain_rules.xml`（規則 `100114`、`100115`），攻擊者於 `SRV01` 將敏感財務檔案壓縮為 `/tmp/.` 隱藏檔並透過 `curl --data-binary` 外傳。
* **正常行為與誤報考量**：
  * 根據課程規則 `ain_rules.xml` 設計邏輯（如規則 `100109` 排除 Wazuh agent 自身定期執行的 `netstat -tulpn`），系統管理員日常維運時亦可能使用 `grep` 檢查腳本設定、透過 SSH 執行例行排程同步（`sync_finance.sh`），或將備份檔壓縮至 `/tmp` 目錄；因此必須先確認告警證據真實存在，再結合變更單與時間軸判斷是否為惡意入侵。

---

## 2. 功能實作與資料流 (Implementation & Data Flow)

### 2.1 環境與設定
* **執行環境**：Python 3.8+（僅使用標準函式庫 `json`、`re`、`datetime`、`pathlib`，無需額外安裝第三方套件）
* **資料來源**：去識別化之 Wazuh 4.x 告警日誌（涵蓋 `WS01` 與 `SRV01` 兩台主機，採用課程 `ain_rules.xml` 規則編號 `100110`、`100111`、`100114`、`100115`）
* **核心參數**：時間戳記容許誤差設定為 `TIME_TOLERANCE_SECONDS = 5.0` 秒。
* **可重跑程式與輸入輸出檔案**：
  * 驗證程式：[src/verify_ai_evidence.py](../src/verify_ai_evidence.py)
  * 基準告警日誌：[data/sample_alerts.json](../data/sample_alerts.json)
  * 模擬 AI 報告：[data/sample_ai_report.md](../data/sample_ai_report.md)
  * 結構化輸出結果：[docs/evidence/verification_result.json](evidence/verification_result.json)

### 2.2 測試環節與資料流
本測試採用離線去識別化日誌，完整驗證「**AI 報告引用解析 $\rightarrow$ Wazuh 基準日誌索引建立 $\rightarrow$ 跨欄位交叉比對 $\rightarrow$ 異常分類輸出**」環節：

```text
[data/sample_ai_report.md] ──(正規表達式解析引用)──┐
                                                   ├──> [verify_ai_evidence.py] ──> 終端機報告 & verification_result.json
[data/sample_alerts.json]  ──(建立 Event ID 索引)──┘
```

---

## 3. 三類測試情況與量化比較 (Test Cases & Quantitative Comparison)

### 3.1 測試案例設計、預期與實際結果

| 測試類別 | 案例編號 | AI 報告引用 ID | 預期結果 | 實際輸出結果 | 證據與資料限制說明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **應命中** | Case 1 | `1734660908.104112` | `VERIFIED` | `VERIFIED` | `WS01` 與時間 `10:15:08.120+0800` 與基準日誌完全一致（`rule.id=100110`）。 |
| **應排除** | Case 2 | `1734661062.104389` | `MISMATCH (TIME_MISMATCH)` | `MISMATCH (TIME_MISMATCH)` | 實際時間為 `10:17:42.450+0800`，AI 誤植為 `10:21:00.000+0800`（偏差 **197.55 秒**）。 |
| **應排除**<br>*(對照組)* | Case 3 | `1734661335.104701` | `MISMATCH (HOST_MISMATCH)` | `MISMATCH (HOST_MISMATCH)` | 實際主機為 `SRV01`，AI 誤植為 `WS01`（`rule.id=100114`）。 |
| **應排除** | Case 4 | `1734661420.104815` | `MISMATCH (ID_NOT_FOUND)` | `MISMATCH (ID_NOT_FOUND)` | AI 依前序時間戳推算並捏造之幻覺 ID，基準日誌無此紀錄。 |
| **資料不足** | Case 5 | `1734661530.104988` | `INSUFFICIENT_DATA` | `INSUFFICIENT_DATA` | 基準日誌該筆紀錄（`rule.id=100115`）遺失 `agent.name` 欄位，無法驗證主機歸屬。 |

### 3.2 與人工判斷之量化比較
針對同一份 AI 報告的 5 筆證據引用進行回查比較：
* **人工肉眼核對**：由於 Case 4 的捏造 ID（`1734661420.104815`）完全符合 Unix 時間戳進位規律，且 Case 3 的時間（`10:22:15.000+0800`）完全正確僅主機名稱從 `SRV01` 誤植為 `WS01`，人工快速審閱 5 筆引用時僅抓出 2 筆明顯異常（漏看高度仿真的假 ID 與主機錯置），且需反覆切換檔案耗時約 3 分鐘。
* **本工具自動化驗證**：執行時間小於 **0.05 秒**，**5 筆中 100% 精準分類**（抓出全部 **3 筆應排除異常**、**1 筆資料不足**與 **1 筆應命中證據**）。

---

## 4. 單一變因對照測試 (Controlled Experiment)

為驗證工具並非僅檢查 Event ID 存在即放行，設計以下單一變因對照測試：
* **對照基準（Case 1：`1734660908.104112`）**：AI 報告引用的 `id`、`timestamp`（`2026-12-20T10:15:08.120+0800`）與 `host`（`WS01`）皆與 Wazuh 紀錄相符 $\rightarrow$ 判定為 `VERIFIED`。
* **單一變因修改（Case 3：`1734661335.104701`）**：保持真實存在的 Event ID 與完全精確的時間戳記（`2026-12-20T10:22:15.000+0800`）不變，**僅將 AI 報告引用的主機名稱由實際的 `SRV01` 修改為 `WS01`**。
* **預期與實際結果**：預期工具能偵測跨主機上下文混淆並攔截；實際執行結果精準輸出 `MISMATCH (HOST_MISMATCH)`（判斷說明：`主機不符：AI 聲稱 WS01，實際紀錄為 SRV01`），證明跨欄位交叉驗證有效。

---

## 5. 分析判斷與證據分級 (Observed / Inferred / Unknown)

### 5.1 審閱順序、事件時間軸與假設驗證
1. 先檢視通過驗證的 **Case 1 (`1734660908.104112`)**，確認 `10:15:08` 於 `WS01` 確實存在 `alice` 搜尋 `.bash_history` 與 `sync_finance.sh` 密碼的告警（`rule.id: 100110`）。
2. 接著回查 **Case 2 (`1734661062.104389`)** 原始日誌，確認 `10:17:42` 於 `WS01` 確實有使用 `sshpass` 連線至 `SRV01` 的紀錄（`rule.id: 100111`，僅 AI 摘要將時間誤植為 `10:21:00`）。
3. 再回查 **Case 3 (`1734661335.104701`)** 原始日誌，確認 `10:22:15` 將 `payroll_2026.csv` 壓縮為 `/tmp/.fin_backup.tar.gz` 的動作實際發生於 `SRV01`（`rule.id: 100114`）。

* **假設驗證結果（假設成立）**：本次測試假設「生成式 AI 產出的資安摘要可能包含主機錯置、時間偏差或捏造事件 ID 等幻覺，必須透過自動化回查機制攔截」——經 5 筆案例實測後精準抓出 3 筆異常與 1 筆資料不足，**假設成立**。
* **漏報（False Negative）與誤報（False Positive）記錄**：
  * **誤報風險**：若 Wazuh 收集端在跨時區轉換或高負載下產生超過 5 秒的寫入延遲，可能使真實事件被誤判為 `TIME_MISMATCH`；此外，如規則 `100109` 所示，正常維運腳本若未事先排除，亦可能產生背景噪音。
  * **漏報風險**：目前腳本僅比對 `id`、`host` 與 `timestamp` 三個欄位，若 AI 報告引用的這三項皆正確，但擅自竄改了「攻擊行為描述」（例如把合法的 `sync_finance.sh` 寫成惡意勒索軟體），現有規則將會產生漏報，需在後續版本加入 `rule.description` 語意比對。

### 5.2 事實、推論與未知項目分類
* **Observed（有紀錄支持的事實）**：
  * `WS01` 於 `10:15:08` 觸發規則 `100110`（搜尋密碼），並於 `10:17:42` 觸發規則 `100111`（以 `sshpass` 連線 `finance_ops@SRV01`）。
  * `SRV01` 於 `10:22:15` 觸發規則 `100114`（將 `/srv/share/finance/payroll_2026.csv` 壓縮為 `/tmp/.fin_backup.tar.gz`）。
  * `sample_alerts.json` 中不存在 `1734661420.104815`（排程持久化）之紀錄。
* **Inferred（推論）**：
  * 攻擊者可能已取得 `WS01` 上 `alice` 帳號權限，從 `sync_finance.sh` 取得明碼密碼後橫向移動至 `SRV01` 打包財務薪資表。
  * 生成式 AI 在彙整跨主機告警時發生上下文混淆（將 `SRV01` 的打包動作標記為 `WS01`），並依攻擊鏈慣性憑空捏造排程持久化事件（Case 4）。
* **Unknown（仍不知道、需補查的項目）**：
  * Case 5（`1734661530.104988`，`rule.id: 100115`）因原始日誌遺失 `agent.name` 欄位，無法確認執行 `curl` 外傳隱藏檔的來源主機究竟是 `SRV01`、`WS01` 或其他未納管端點。
  * 尚未確認 `198.51.100.99:8080` 接收端是否已實際完成檔案寫入，以及 `alice` 帳號是否為本人操作。

### 5.3 後續處置與複測建議
* **後續處置**：請 SOC 分析師立即登入 Wazuh Indexer 查詢 `1734661530.104988` 完整原始文件以補齊 `agent.name`，並依 IR Runbook 對 `WS01` 與 `SRV01` 進行網路隔離與密碼重設。
* **工具改進與複測**：後續可為 `verify_ai_evidence.py` 新增「無 Event ID 時以 `時間區間 + 主機 + rule.id` 模糊回查」功能，並針對缺失 `agent.name` 的紀錄自動改以 `agent.id`（如 `002` 對應 `SRV01`）進行二次輔助比對後複測。

---

## 6. 親自執行核對紀錄與截圖 (Execution Proof)

* **執行指令**：`python src\verify_ai_evidence.py`
* **親自核對紀錄**：人工開啟 `data/sample_alerts.json` 核對第 3 筆紀錄（`id: "1734661335.104701"`），確認原始欄位 `"agent": {"id": "002", "name": "SRV01"}` 與 `"rule": {"id": "100114"}`，與程式輸出的 `MISMATCH (HOST_MISMATCH)`（`主機不符：AI 聲稱 WS01，實際紀錄為 SRV01`）完全一致。
* **執行畫面截圖**：
  ![終端機執行與驗證結果截圖](evidence/terminal_result.png)

---

## 7. AI 使用說明 (AI Usage Disclosure)

* **使用階段與用途**：
  1. **測試資料與腳本架構設計**：使用生成式 AI（Gemini）協助依照課程 `ain_rules.xml` 規則格式設計去識別化 Wazuh 測試日誌、規劃 5 種邊界測試案例（含單一變因對照組與擬真幻覺 ID），以及撰寫 Python 交叉比對腳本。
  2. **報告結構整理**：使用 AI 協助將執行結果與分析結論整理為符合課程報告範本原則的 Markdown 報告草稿。
* **人工核對與修正**：
  * 所有測試日誌中的 IP 與帳號均經人工確認已完成去識別化（無真實環境敏感情資）；Python 腳本的路徑解析邏輯與 5 筆測試案例的輸出結果均由本人於本機終端機實際執行、逐筆核對原始 JSON 欄位並截圖驗證無誤。
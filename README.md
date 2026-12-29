# Wazuh AI 資安報告證據驗證工具 (Wazuh AI Evidence Verifier)

本專案為資安實務課程期末專題（**主題8：檢查AI報告的證據**），透過自動化Python腳本交叉比對 AI 生成的資安事件研判摘要與 Wazuh 原始告警紀錄，抓出AI常見的幻覺（捏造不存在的Event ID）、主機名稱錯置（`WS01`與`SRV01`混淆）、時間戳記偏差，以及欄位缺失導致無法回查（資料不足）的問題。

---

## 1. 專案目錄結構

```text
test/
├── README.md                        # 專案說明與助教重跑指南
├── src/
│   └── verify_ai_evidence.py        # 核心證據交叉比對驗證程式
├── data/
│   ├── sample_alerts.json           # 去識別化之 Wazuh 基準告警日誌 (含 WS01, SRV01)
│   └── sample_ai_report.md          # 模擬 AI 產出的資安事件研判報告 (含 5 筆測試案例)
└── docs/
    ├── technical-test-report.md     # 技術測試報告
    └── evidence/                    # 執行輸出與終端機截圖
        ├── verification_result.json # 程式自動匯出的詳細比對結果
        └── terminal_result.png      # 終端機執行結果截圖

## 2. 環境需求 (Environment Requirements)

* **作業系統**：Windows 10/11、Linux (Ubuntu) 或 macOS 皆可
* **執行環境**：Python 3.8 或以上版本（可於終端機輸入 `python --version` 確認）
* **相依套件**：無需安裝任何第三方套件（僅使用 Python 內建標準函式庫 `json`、`re`、`datetime`、`pathlib`）

---

## 如何重跑

1. **下載並進入專案根目錄**
   ```bash
   git clone <https://github.com/chencatrina28-ctrl/test.git>
   cd wazuh-ai-evidence-verifier
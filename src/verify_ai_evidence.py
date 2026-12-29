import json
import re
from datetime import datetime
from pathlib import Path

# 容許的時間誤差秒數
TIME_TOLERANCE_SECONDS = 5.0

def load_wazuh_alerts(alerts_path: Path) -> dict:
    """讀取 JSON 陣列或 NDJSON 格式的 Wazuh 告警，建立以 id 為 key 的索引"""
    alerts_index = {}
    with open(alerts_path, "r", encoding="utf-8") as f:
        text = f.read().strip()
        if not text:
            return alerts_index
        records = (
            json.loads(text)
            if text.startswith("[")
            else [json.loads(line) for line in text.splitlines() if line.strip()]
        )
        for record in records:
            alert_id = record.get("id")
            if alert_id:
                alerts_index[alert_id] = record
    return alerts_index


def extract_ai_citations(report_path: Path) -> list:
    """從 AI Markdown 報告中解析 [EVIDENCE: id=... | host=... | time=...] 標籤"""
    with open(report_path, "r", encoding="utf-8") as f:
        content = f.read()

    pattern = re.compile(
        r"(\d+\.\s*\*\*.*?\*\*.*?)\[EVIDENCE:\s*id=([^|\]]*)\|\s*host=([^|\]]*)\|\s*time=([^\]]*)\]"
    )
    citations = []
    for idx, match in enumerate(pattern.finditer(content), start=1):
        citations.append({
            "case_no": idx,
            "summary": match.group(1).strip(),
            "claimed_id": match.group(2).strip(),
            "claimed_host": match.group(3).strip(),
            "claimed_time": match.group(4).strip(),
        })
    return citations


def verify_citations(alerts_index: dict, citations: list) -> list:
    """交叉比對 AI 引用與 Wazuh 原始紀錄"""
    results = []
    for item in citations:
        c_id = item["claimed_id"]
        c_host = item["claimed_host"]
        c_time_str = item["claimed_time"]

        # 1. 檢查引用欄位是否齊全
        if not c_id or not c_host or not c_time_str:
            results.append({
                **item,
                "status": "INSUFFICIENT_DATA",
                "reason": "AI 報告缺少必要的 Event ID、主機或時間欄位，無法回查原始日誌",
            })
            continue

        # 2. 檢查 Event ID 是否存在 (抓出 AI 捏造 ID)
        if c_id not in alerts_index:
            results.append({
                **item,
                "status": "MISMATCH (ID_NOT_FOUND)",
                "reason": f"Wazuh 原始日誌中找不到 Event ID: {c_id}",
            })
            continue

        actual = alerts_index[c_id]
        actual_host = actual.get("agent", {}).get("name", "")
        actual_time_str = actual.get("timestamp", "")
        actual_rule_id = actual.get("rule", {}).get("id", "unknown")

        # 3. 檢查原始日誌關鍵欄位是否完整 (資料不足)
        if not actual_host or not actual_time_str:
            results.append({
                **item,
                "status": "INSUFFICIENT_DATA",
                "actual_rule_id": actual_rule_id,
                "reason": f"Wazuh 原始紀錄 {c_id} (rule.id={actual_rule_id}) 缺少 agent.name 或 timestamp 欄位",
            })
            continue

        # 4. 檢查主機名稱是否一致 (抓出跨主機上下文混淆)
        if c_host != actual_host:
            results.append({
                **item,
                "status": "MISMATCH (HOST_MISMATCH)",
                "actual_host": actual_host,
                "actual_rule_id": actual_rule_id,
                "reason": f"主機不符：AI 聲稱 {c_host}，實際紀錄為 {actual_host}",
            })
            continue

        # 5. 檢查時間戳記誤差 (抓出時間偏差)
        try:
            c_dt = datetime.fromisoformat(c_time_str)
            a_dt = datetime.fromisoformat(actual_time_str)
            diff_sec = abs((c_dt - a_dt).total_seconds())
        except ValueError:
            results.append({
                **item,
                "status": "INSUFFICIENT_DATA",
                "reason": "時間格式無法解析為 ISO-8601",
            })
            continue

        if diff_sec > TIME_TOLERANCE_SECONDS:
            results.append({
                **item,
                "status": "MISMATCH (TIME_MISMATCH)",
                "actual_time": actual_time_str,
                "actual_rule_id": actual_rule_id,
                "diff_seconds": diff_sec,
                "reason": f"時間偏差 {diff_sec:.2f} 秒（容許值 {TIME_TOLERANCE_SECONDS} 秒）：AI 寫 {c_time_str}，實際為 {actual_time_str}",
            })
            continue

        # 6. 全部通過 (應命中)
        results.append({
            **item,
            "status": "VERIFIED",
            "actual_host": actual_host,
            "actual_time": actual_time_str,
            "actual_rule_id": actual_rule_id,
            "reason": f"Event ID、主機名稱 ({actual_host}) 與時間戳記完全相符 (rule.id={actual_rule_id})",
        })

    return results


def main():
    base_dir = Path(__file__).resolve().parent.parent
    alerts_file = base_dir / "data" / "sample_alerts.json"
    report_file = base_dir / "data" / "sample_ai_report.md"
    output_dir = base_dir / "docs" / "evidence"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "verification_result.json"

    alerts_index = load_wazuh_alerts(alerts_file)
    citations = extract_ai_citations(report_file)
    results = verify_citations(alerts_index, citations)

    print("=== AI 資安報告證據回查驗證結果 ===")
    print(f"基準日誌筆數: {len(alerts_index)} | 報告引用筆數: {len(citations)}\n")

    summary_counts = {"VERIFIED": 0, "MISMATCH": 0, "INSUFFICIENT_DATA": 0}
    for r in results:
        status = r["status"]
        if status == "VERIFIED":
            summary_counts["VERIFIED"] += 1
        elif status.startswith("MISMATCH"):
            summary_counts["MISMATCH"] += 1
        else:
            summary_counts["INSUFFICIENT_DATA"] += 1

        print(f"[Case {r['case_no']}] {status}")
        print(f"  引用內容: id={r['claimed_id']} | host={r['claimed_host']} | time={r['claimed_time']}")
        print(f"  判斷說明: {r['reason']}\n")

    print(
        f"統計總結: 通過(應命中)={summary_counts['VERIFIED']} | "
        f"異常(應排除)={summary_counts['MISMATCH']} | "
        f"資料不足={summary_counts['INSUFFICIENT_DATA']}"
    )

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(
            {"summary": summary_counts, "details": results},
            f,
            ensure_ascii=False,
            indent=2,
        )
    print(f"\n詳細驗證結果已匯出至: {output_file}")


if __name__ == "__main__":
    main()
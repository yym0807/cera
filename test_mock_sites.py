"""
端到端測試：使用 TrustLens orchestrator 偵測 5 個靶機場景。
直接呼叫 orchestrator.analyze()，不需要啟動 FastAPI 伺服器。
"""
import json
import sys
import os

# 確保專案根目錄在 sys.path
sys.path.insert(0, os.path.dirname(__file__))

from backend.agent.orchestrator import orchestrator
from backend.schemas import AnalyzeRequest


# 5 個靶機的模擬請求（使用假的釣魚網域，對應 mock_phishing_sites 的場景）
TEST_CASES = [
    {
        "name": "靶機 1：中華郵政包裹補繳詐騙",
        "request": AnalyzeRequest(
            url="https://post-tw-redelivery.top/pay",
            page_title="中華郵政 - 包裹異常補繳運費通知",
            source="dashboard",
        ),
    },
    {
        "name": "靶機 2：國泰世華網銀登入釣魚",
        "request": AnalyzeRequest(
            url="https://cathaybk-secure-login.top/mybank",
            page_title="國泰世華銀行 - 網路銀行登入",
            source="dashboard",
        ),
    },
    {
        "name": "靶機 3：蝦皮一頁式購物詐騙",
        "request": AnalyzeRequest(
            url="https://shopee-flash-deals.xyz/dyson-v15",
            page_title="蝦皮限時特賣 - Dyson V15 吸塵器限量 $1,299",
            source="dashboard",
        ),
    },
    {
        "name": "靶機 4：LINE 圖片藏字＋提示詞注入",
        "request": AnalyzeRequest(
            url="https://line-security-center.xyz/verify",
            page_title="LINE 帳號安全中心 - 異常登入驗證",
            source="dashboard",
        ),
    },
    {
        "name": "靶機 5：PayPal 多層跳轉＋品牌偽冒",
        "request": AnalyzeRequest(
            url="https://login.paypal.com.verify-account.xyz/auth",
            page_title="PayPal - Verify Your Account",
            source="dashboard",
        ),
    },
]


def print_report(name: str, report):
    """精簡輸出鑑識報告。"""
    print(f"\n{'=' * 60}")
    print(f"  {name}")
    print(f"{'=' * 60}")

    level_icon = {"safe": "🟢", "suspicious": "🟡", "high_risk": "🔴"}.get(
        report.risk_level, "⚪"
    )
    print(f"  風險評分：{report.risk_score}/100  {level_icon} {report.risk_level}")
    print(f"  宣稱品牌：{report.claimed_brand or '(無)'}")
    print(f"  真實身分：{report.verified_identity or '(無)'}")
    print(f"  品牌矛盾：{report.brand_identity_mismatch}")
    print(f"  摘要：{report.executive_summary}")

    if report.evidences:
        print(f"\n  證據鏈 ({len(report.evidences)} 項)：")
        for ev in report.evidences:
            sev_icon = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵"}.get(
                ev.severity, "⚪"
            )
            print(f"    {sev_icon} [{ev.category}] {ev.title}")
            print(f"       {ev.detail[:120]}")

    if report.tool_traces:
        print(f"\n  工具執行軌跡：")
        for t in report.tool_traces:
            status_icon = {"success": "✅", "error": "❌", "skipped": "⏭️"}.get(
                t.status, "❓"
            )
            print(f"    {status_icon} [{t.stage}] {t.tool_name} ({t.duration_ms}ms)")
            print(f"       {t.summary[:100]}")


if __name__ == "__main__":
    print("TrustLens 靶機端到端偵測測試")
    print(f"共 {len(TEST_CASES)} 個測試場景\n")

    for i, tc in enumerate(TEST_CASES, 1):
        print(f"\n>>> 正在偵測 [{i}/{len(TEST_CASES)}] {tc['name']}...")
        try:
            report = orchestrator.analyze(tc["request"])
            print_report(tc["name"], report)
        except Exception as e:
            print(f"  ❌ 偵測失敗：{e}")

    print(f"\n{'=' * 60}")
    print("全部測試完成")

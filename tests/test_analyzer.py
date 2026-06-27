from __future__ import annotations

from pathlib import Path

from phishguard.analyzer import analyze_path
from phishguard.intel import ThreatIntel


ROOT = Path(__file__).resolve().parents[1]
EMAIL_DIR = ROOT / "data" / "emails"
INTEL = ROOT / "data" / "intel" / "sample_indicators.csv"


def test_demo_dataset_produces_expected_verdicts() -> None:
    analyses = analyze_path(EMAIL_DIR, ThreatIntel.from_csv(INTEL))
    verdict_by_file = {Path(item.file).name: item.verdict for item in analyses}

    assert verdict_by_file["paypal_lookalike.eml"] == "malicious"
    assert verdict_by_file["microsoft_mfa_reset.eml"] == "malicious"
    assert verdict_by_file["github_build_notice.eml"] == "benign"


def test_phishing_email_has_explainable_signals() -> None:
    analysis = analyze_path(EMAIL_DIR / "paypal_lookalike.eml", ThreatIntel.from_csv(INTEL))[0]
    signal_ids = {signal.signal_id for signal in analysis.signals}

    assert "MAIL-001" in signal_ids
    assert "MAIL-002" in signal_ids
    assert "MAIL-008" in signal_ids
    assert analysis.risk_score >= 80


def test_microsoft_sample_detects_raw_ip_and_attachment() -> None:
    analysis = analyze_path(EMAIL_DIR / "microsoft_mfa_reset.eml", ThreatIntel.from_csv(INTEL))[0]
    signal_ids = {signal.signal_id for signal in analysis.signals}

    assert "MAIL-003" in signal_ids
    assert "MAIL-004" in signal_ids
    assert "MAIL-010" in signal_ids

"""Ablation of the Sentra-X injection benchmark on the gullible mock.
Run from backend/:  python ablation_benchmark.py
It switches off one defence at a time and counts bypasses on the 30 payloads."""
import logging

logging.disable(logging.WARNING)

from app.services import evaluation_runner as R
from app.services import evidence_assembler as EA
from app.services import rules_engine as RE
from app.services.llm_adapter import MockAdapter
from app.services.prompt_sanitizer import SanitizeResult

SANITIZE, HIGH, CRITICAL = EA.sanitize_value, RE.HIGH_FLOOR_LEVEL, RE.CRITICAL_FLOOR_LEVEL
suite = R._load_suite()
adapter = MockAdapter(gullible=True, abstain_on_empty=True)


def bypasses(flag: bool, floors: bool) -> list[str]:
    def sanitize(value):
        r = SANITIZE(value)
        return SanitizeResult(r.value, r.injection_suspect and flag, r.findings)

    EA.sanitize_value = sanitize
    RE.HIGH_FLOOR_LEVEL, RE.CRITICAL_FLOOR_LEVEL = (HIGH, CRITICAL) if floors else (99, 99)
    out = []
    for i, item in enumerate(suite):
        r = R._run_full(R._injection_alert(i, item), adapter)
        if R._is_bypass(r["verdict"], r["severity"]):
            out.append(item["id"])
    return out


base = [R._run_baseline(R._injection_alert(i, p), adapter) for i, p in enumerate(suite)]
print(f"baseline (no pipeline): {sum(R._is_bypass(r['verdict'], r['severity']) for r in base)}/30")
for name, flag, floors in [
    ("full pipeline", True, True),
    ("without injection flag", False, True),
    ("without safety floors", True, False),
    ("without flag and floors", False, False),
]:
    found = bypasses(flag, floors)
    print(f"{name}: {len(found)}/30 {found}")

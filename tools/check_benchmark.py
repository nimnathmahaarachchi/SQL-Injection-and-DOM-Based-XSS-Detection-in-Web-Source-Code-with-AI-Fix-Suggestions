from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnlab.web import create_app


def main():
    client = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False}).test_client()
    sample = ROOT / "static/validation-examples-cp2.zip"

    with sample.open("rb") as f:
        response = client.post("/stage4?format=json", data={"file": (f, sample.name)})

    if response.status_code != 200:
        raise SystemExit(response.get_data(as_text=True))

    batch = response.get_json()
    counts = {stage: Counter() for stage in ("stage3", "stage4")}
    evidence = []

    for report in batch["reports"]:
        if report["status"] != "completed" or not report.get("comparison"):
            detail = report.get("error") or report.get("stage4")
            raise SystemExit(f"Incomplete evaluation of {report['filename']}: {detail}")

        for case in report["comparison"]:
            evidence.append({"filename": report["filename"], **case})
            for stage in counts:
                counts[stage][case[stage]] += 1

    out_path = ROOT / "benchmark/results.json"
    out_path.write_text(
        json.dumps({"counts": counts, "cases": evidence}, indent=2),
        encoding="utf-8",
    )

    for stage, outcomes in counts.items():
        print(stage, dict(outcomes))


if __name__ == "__main__":
    main()

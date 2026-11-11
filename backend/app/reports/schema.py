"""Write the report JSON Schema to a file:  python -m app.reports.schema report.schema.json"""

import json
import sys
from pathlib import Path
from typing import Any

from app.reports.model import Report


def report_schema() -> dict[str, Any]:
    schema = Report.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://github.com/kareembahri/sentinelqa/backend/report.schema.json"
    return schema


def schema_text() -> str:
    return json.dumps(report_schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "report.schema.json")
    target.write_text(schema_text(), encoding="utf-8", newline="\n")
    print(f"Wrote {target}")

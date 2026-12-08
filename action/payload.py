"""Construct the authenticated intake body without re-serializing SBOM bytes."""

import base64
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1]).resolve()
report = json.loads((directory / "report.json").read_bytes())
payload = {"report": report}
if report.get("sbom"):
    path = (directory / report["sbom"]["filename"]).resolve()
    path.relative_to(directory)
    payload["sbom_b64"] = base64.b64encode(path.read_bytes()).decode("ascii")
print(json.dumps(payload))

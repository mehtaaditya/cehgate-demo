"""Machine-readable events. Callers pass metadata, never payloads or credentials."""
from datetime import datetime, timezone
import json
import sys

def emit(event, **fields):
    print(json.dumps(dict(at=datetime.now(timezone.utc).isoformat(), event=event, **fields)), file=sys.stderr, flush=True)

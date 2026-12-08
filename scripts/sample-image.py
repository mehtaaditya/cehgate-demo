"""Create a deterministic, inspection-only Docker archive from the fixture's installed dependency."""

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
service = root / "sample-service"
pkg = service / "node_modules/lodash"
if not (pkg / "package.json").is_file():
    raise SystemExit("First run npm ci --ignore-scripts inside sample-service")


def archive(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


files = [
    (f"app/{p.relative_to(service)}", p.read_bytes())
    for p in sorted(pkg.rglob("*"))
    if p.is_file()
]
files += [
    (f"app/{name}", (service / name).read_bytes())
    for name in ("src/server.js", "package.json", "package-lock.json")
]
layer = archive(files)
digest = hashlib.sha256(layer).hexdigest()
config = json.dumps(
    dict(
        architecture="amd64",
        os="linux",
        config={},
        rootfs={"type": "layers", "diff_ids": ["sha256:" + digest]},
    )
).encode()
name = hashlib.sha256(config).hexdigest() + ".json"
manifest = [
    {
        "Config": name,
        "RepoTags": ["cehgate-sample:fixture"],
        "Layers": [digest + "/layer.tar"],
    }
]
data = archive(
    [
        (name, config),
        (digest + "/layer.tar", layer),
        ("manifest.json", json.dumps(manifest).encode()),
    ]
)
(root / "fixtures/sample-image.tar.gz").write_bytes(gzip.compress(data, mtime=0))

"""Build a CycloneDX component inventory from Go build info in the release binary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

binary, target, version, destination = sys.argv[1:]
lines = subprocess.check_output(["go", "version", "-m", binary], text=True).splitlines()
modules = []
for line in lines[1:]:
    fields = line.strip().split()
    if fields and fields[0] == "dep":
        modules.append({"type": "library", "name": fields[1], "version": fields[2]})
modules.append({"type": "framework", "name": "Go standard library", "version": lines[0].split()[-1]})
document = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"component": {
        "type": "application", "name": "DeployDoctor", "version": version,
        "properties": [{"name": "target", "value": target}],
        "hashes": [{"alg": "SHA-256", "content": hashlib.file_digest(open(binary, "rb"), "sha256").hexdigest()}]
    }},
    "components": sorted(modules, key=lambda item: item["name"]),
}
Path(destination).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

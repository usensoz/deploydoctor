#!/usr/bin/env python3
"""Capture DeployDoctor against a local, deliberately failing health route."""

import http.server
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == "/ready" else 503)
        self.end_headers()

    def log_message(self, *_):
        pass


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    assets = pathlib.Path(__file__).resolve().parents[1] / "docs" / "assets"
    assets.mkdir(exist_ok=True)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as project:
                port = server.server_port
                pathlib.Path(project, "deploydoctor.yaml").write_text(
                    f"""enabled: [network]
ports:
  - port: {port}
    expect: free
endpoints:
  - url: http://127.0.0.1:{port}/ready
  - url: http://127.0.0.1:{port}/health
""",
                    encoding="utf-8",
                )
                command = ["scan", "--allow-network", "--no-color"]
                records = [
                    {"version": 2, "width": 112, "height": 25,
                     "title": "DeployDoctor local port conflict"},
                    [0, "o", "$ deploydoctor scan --allow-network --no-color\r\n"],
                ]
                start = time.monotonic()
                with subprocess.Popen(
                    [binary, *command], cwd=project, stdout=subprocess.PIPE,
                    text=True, encoding="utf-8",
                ) as process:
                    for line in process.stdout:
                        records.append(
                            [round(time.monotonic() - start, 6), "o",
                             line.rstrip("\n") + "\r\n"]
                        )
                    if process.wait() != 1:
                        raise RuntimeError("Expected a failing fixture scan")
                result = subprocess.run(
                    [binary, *command, "--json"], cwd=project,
                    capture_output=True, check=False,
                )
                report = json.loads(result.stdout)
                if result.returncode != 1 or not any(
                    item["code"] == "ROOT001" for item in report["root_causes"]
                ):
                    raise RuntimeError("Expected a correlated failure in the fixture")
                (assets / "demo.cast").write_text(
                    "".join(json.dumps(line, ensure_ascii=False) + "\n" for line in records),
                    encoding="utf-8",
                )
                (assets / "demo.json").write_bytes(result.stdout)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()

#!/bin/sh
# Expects a locally installed DeployDoctor on PATH.
set -eu
deploydoctor ci --path "${1:-.}" --only env --fail-on warning --format sarif

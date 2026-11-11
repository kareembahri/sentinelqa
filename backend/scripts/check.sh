#!/bin/sh
# All code checks for the backend. Each tool prints its own report; the script
# continues after a failure so you see every problem at once, then exits non-zero.
status=0
echo "== ruff (style and common bugs)";            ruff check . || status=1
echo "== mypy (types)";                            mypy || status=1
echo "== bandit (security patterns)";              bandit -q -c pyproject.toml -r app worker || status=1
echo "== pip-audit (known vulnerable libraries)";  pip-audit -r requirements.lock --no-deps --disable-pip --progress-spinner off || status=1
if [ "$status" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit $status

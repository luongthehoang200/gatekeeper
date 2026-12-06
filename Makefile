PY := .venv/bin/python

.PHONY: install test demo run scan dashboard
install:            ## create venv and install everything
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements-dev.txt
test:               ## run the 54 security tests
	.venv/bin/pytest -v
demo:               ## run the 12-scene attack/defense demo (add ARGS=--pause to present)
	$(PY) scripts/demo.py $(ARGS)
run:                ## start the gateway on :8000
	.venv/bin/uvicorn gatekeeper.main:app --port 8000
dashboard:          ## show the security dashboard for gatekeeper.db
	$(PY) -m gatekeeper.dashboard
scan:               ## SAST (bandit, semgrep) + dependency CVEs (pip-audit)
	mkdir -p reports
	.venv/bin/bandit -c pyproject.toml -r gatekeeper scripts
	.venv/bin/semgrep scan --config p/python --config p/owasp-top-ten --config p/jwt --metrics=off --error gatekeeper scripts
	.venv/bin/pip-audit -r requirements.txt

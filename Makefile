.PHONY: lint schemas validate test check-all

lint:
	.venv/bin/ruff check src tests examples
	.venv/bin/ruff format --check src tests examples
	.venv/bin/mypy src

schemas:
	.venv/bin/sampati-sdk export-schemas --out schemas

schemas-check:
	.venv/bin/sampati-sdk export-schemas --out schemas --check

validate:
	.venv/bin/sampati-sdk validate examples/reference-platform
	.venv/bin/sampati-sdk validate examples/reference-compliance

test:
	.venv/bin/pytest --cov

check-all: lint schemas-check validate test

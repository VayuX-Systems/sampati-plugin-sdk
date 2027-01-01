.PHONY: build test validate lint typecheck coverage rust-lint rust-test check-all

build:
	npm run build

test:
	npm test

validate:
	npm run validate

lint:
	npm run lint

typecheck:
	npm run typecheck

coverage:
	npm run coverage

rust-lint:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

rust-test:
	cargo test --locked

check-all: lint typecheck build test validate rust-lint rust-test
	node scripts/check-versions.mjs
	bash scripts/dco-check.test.sh

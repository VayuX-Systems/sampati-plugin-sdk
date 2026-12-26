.PHONY: build test validate rust-lint rust-test check-all

build:
	npm run build

test:
	npm test

validate:
	npm run validate

rust-lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

rust-test:
	cargo test

check-all: build test validate rust-lint rust-test

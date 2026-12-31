SHELL := /usr/bin/env bash
.PHONY: help setup check lint lint-fix test dry-run
.DEFAULT_GOAL := help

VENV := $(HOME)/.local/venvs/fresh-resolvers
CACHE := /tmp/.uv-cache-fresh-resolvers
UV := UV_PROJECT_ENVIRONMENT=$(VENV) UV_CACHE_DIR=$(CACHE) UV_LINK_MODE=copy uv

help:
	@echo "fresh-resolvers (runner branch):"
	@echo "  make setup     - Create isolated venv and sync dependencies"
	@echo "  make check     - Run lint + unit tests"
	@echo "  make lint      - Run ruff check + format check"
	@echo "  make lint-fix  - Auto-fix ruff lint and format"
	@echo "  make test      - Run offline unit tests"
	@echo "  make dry-run   - Quick live dry-run against AU & GB"

setup:
	$(UV) sync --group dev

check: lint test

lint:
	$(UV) run --group dev ruff check bin tests
	$(UV) run --group dev ruff format --check bin tests

lint-fix:
	$(UV) run --group dev ruff check --fix bin tests
	$(UV) run --group dev ruff format bin tests

test:
	$(UV) run --group dev pytest -v

dry-run:
	$(UV) run python3 bin/collect-resolvers.py --countries AU GB --min-total 1 --min-per-country 1 --max-candidates-per-country 32 --dry-run

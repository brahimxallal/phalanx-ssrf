PYTHON ?= python3
PIPX ?= pipx

.PHONY: install-user install-dev test lint typecheck check build deb clean

install-user:
	$(PIPX) install --force .

install-dev:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .

typecheck:
	$(PYTHON) -m mypy src

check: lint typecheck test
	$(PYTHON) -m compileall src tests
	$(PYTHON) -m pip check

build:
	$(PYTHON) -m build

deb:
	dpkg-buildpackage -us -uc -b

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

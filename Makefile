.PHONY: help install install-dev run lint format type-check test test-ui test-cov benchmark security security-full docker docker-run build docs pre-commit dev all clean

help:
	@echo "pkggate development commands"
	@echo ""
	@echo "Setup:"
	@echo "  make install         Install production dependencies"
	@echo "  make install-dev     Install development dependencies"
	@echo "  make run             Start pkggate from source"
	@echo ""
	@echo "Code quality:"
	@echo "  make lint            Run Ruff linting checks"
	@echo "  make format          Auto-format code with Ruff"
	@echo "  make type-check      Run MyPy type checking"
	@echo "  make test            Run Python unit tests"
	@echo "  make test-ui         Run dashboard JavaScript tests (requires Node.js)"
	@echo "  make test-cov        Run tests with coverage"
	@echo "  make benchmark       Run public client compatibility benchmarks"
	@echo ""
	@echo "Security and release:"
	@echo "  make security        Run Bandit and pip-audit"
	@echo "  make security-full   Run security scans plus Trivy"
	@echo "  make build           Build wheel and source distribution"
	@echo "  make docs            Build documentation with strict links"
	@echo ""
	@echo "Docker:"
	@echo "  make docker          Build Docker image locally"
	@echo "  make docker-run      Build and run Docker container"
	@echo ""
	@echo "Development:"
	@echo "  make pre-commit      Install and run pre-commit hooks"
	@echo "  make dev             Full development setup"
	@echo "  make all             Run lint, type-check, test and security"
	@echo "  make clean           Remove build artifacts"

install:
	python -m pip install --upgrade pip
	pip install -e .

install-dev:
	python -m pip install --upgrade pip
	pip install -e ".[dev]"

run:
	python -m pkggate

lint:
	ruff check src tests scripts

format:
	ruff format src tests scripts

type-check:
	mypy src scripts --ignore-missing-imports

test:
	pytest tests/ -v

test-ui:
	node --test tests/ui/*.test.cjs
	node --check src/pkggate/ui/static/activity.js
	node --check src/pkggate/ui/static/app.js

test-cov:
	pytest tests/ -v --cov=src/pkggate --cov-report=html --cov-report=term-missing

benchmark:
	python3 scripts/compatibility_benchmark.py --base-url http://127.0.0.1:8080 --output docs/assets/compatibility-benchmark.json

security:
	bandit -r src/ -c .bandit.yaml
	pip-audit --progress-spinner off

security-full: security
	docker build -t pkggate:local .
	trivy image pkggate:local

docker:
	docker build -t pkggate:local .

docker-run: docker
	docker run -p 8080:8080 \
		-v $(PWD)/config:/app/config:ro \
		-v pkggate-data:/app/data \
		pkggate:local

build:
	python -m build

docs:
	mkdocs build --strict

pre-commit:
	pre-commit install
	pre-commit run --all-files

dev: install-dev pre-commit

all: lint type-check test test-ui security

clean:
	rm -rf build/ dist/ *.egg-info/ src/*.egg-info/
	rm -rf .pytest_cache/ .mypy_cache/ .ruff_cache/
	rm -rf htmlcov/ coverage.xml .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete

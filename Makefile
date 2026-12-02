.PHONY: lint type test build image smoke act

lint:
	uv run ruff check
	uv run ruff format --check
	uv run python scripts/check_text.py
	uv run python scripts/gen_findings_doc.py --check
	uv run python scripts/gen_config_doc.py --check
	uv run python scripts/export_openapi.py --check
	uv run python scripts/check_license_sync.py
	uv run python scripts/check_security_insights.py

type:
	uv run ty check

test:
	uv run pytest packages/sealgate -n auto --cov=sealgate --cov-report=term-missing:skip-covered --cov-report=xml:coverage-sealgate.xml --cov-fail-under=85
	uv run pytest packages/sealgate-server -n auto --cov=sealgate_server --cov-report=term-missing:skip-covered --cov-report=xml:coverage-sealgate-server.xml --cov-fail-under=80

build:
	uv build --all-packages --build-constraints build-constraints.txt --require-hashes

image:
	docker build -t sealgate:dev .

smoke:
	scripts/smoke_image.sh sealgate:dev

# codeql.yml only runs when the event says the repository is public; its event file does.
# Runs the workflows locally with act. Publish, sign and attest steps skip themselves
# when the ACT env var is set. Nothing is pushed anywhere.
# The extra mount lets the image smoke test bind mount temp dirs through the host Docker socket.
# The artifact server lets the release jobs pass files to each other, as on GitHub.
ACT_FLAGS = --container-options "-v /tmp/act-smoke:/tmp/act-smoke" --artifact-server-path /tmp/act-artifacts

act:
	@mkdir -p /tmp/act-smoke /tmp/act-artifacts
	act pull_request -W .github/workflows/ci.yml $(ACT_FLAGS)
	act pull_request -W .github/workflows/codeql.yml -e .github/act/event-pr-public.json $(ACT_FLAGS)
	@if [ -f .github/workflows/release.yml ]; then \
		act push -W .github/workflows/release.yml -e .github/act/event-tag.json $(ACT_FLAGS); \
	fi

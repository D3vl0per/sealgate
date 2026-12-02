# Contributing

## Setup

[docs/developer-guide.md](docs/developer-guide.md) has the tool versions, the layout and the
steps to add a check, a matcher or a mutation. The short version:

```
uv python install 3.12
uv sync
make lint type test
```

## Gates

A pull request must pass what CI runs:

- `make lint`: ruff check and format, no en or em dashes in Markdown, the exact SPDX header in every
  source file, generated docs up to date (`docs/findings.md`, the config reference in
  `docs/operations.md`, `docs/openapi.json`) and identical license copies in the packages
- `make type`: ty
- `make test`: pytest with coverage of at least 85 percent for `sealgate` and 80 percent for
  `sealgate-server`, on Python 3.12, 3.13 and 3.14 in CI
- `make image smoke` when you touch the server, the Dockerfile or the image config
- `make act` when you touch a workflow

Write the failing test first. A new finding code needs a test that triggers it and one that
must not, and a mutation if an attacker could produce the case.

## Rules

- Every new `.py` file starts with `# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause`. UI files carry the
  same identifier in a `//`, `/* */` or `<!-- -->` comment. Type hints everywhere.
- Verdicts, logs, metrics, API errors and the UI never contain field values or document text.
  Names, counts, sizes, hashes and pass or fail are fine.
- sealgate reports. It does not hold, delete or forward documents, and it does not validate
  signature trust. Changes that add those are out of scope.
- The web UI has no framework, no build step and nothing loaded from another origin.
- Docs: short sentences, no en or em dashes, no marketing words.
- Commit subjects look like `type(scope): what changed`, for example `feat(server): ...`,
  `fix(tools): ...` or `docs: ...`. One topic per pull request.

## No real documents

Never put a real document, a scan of one or sensitive values in an issue, a pull request, a test
or a fixture. Use the synthetic corpus from `sealgate.tools.fixtures` and `sealgate mutate`.
Keep local samples in `.local-fixtures/`, which git ignores. Security problems go through
[SECURITY.md](SECURITY.md), not through public issues.

## License of contributions

By sending a contribution you agree that it is licensed under the project license, the Mozilla
Public License 2.0 with the Commons Clause condition (see [LICENSE](LICENSE)). There is no
separate contributor agreement.

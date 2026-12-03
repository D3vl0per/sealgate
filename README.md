# sealgate

sealgate checks that an incoming PDF matches a document layout you have approved and carries
nothing else. You teach it the layout from real samples. For each new file it returns a verdict
with findings and an attack signal. It is a Python library, a command line tool and an HTTP
service with a small web UI, shipped as wheels and a container image.

## Why

A valid signature only tells you who signed a file. A signed PDF that looks normal can still
hold a script, an attached file, a later revision that changes what is shown, bytes after the
end of the file, or text the issuer never wrote. Parsers also disagree about malformed files,
so a checker and a reader can see two different documents.

sealgate is built for intake where many files share one layout. It learns that layout from
samples: object structure, fixed text, fonts, images, page drawing instructions and a rule for
each variable field. Each difference becomes a finding.

## What it detects

| Check | Looks for | Codes |
| --- | --- | --- |
| Intake and size | empty file, over the limit, no header or end marker, encryption, size outside the learned range | `EMPTY` `TOO_LARGE` `BAD_HEADER` `NO_EOF` `ENCRYPTED` `FILE_SIZE` |
| Raw keywords | risky names in the raw syntax and inside objects, object streams included | `RAW_KEYWORD` `OBJECT_KEYWORD` |
| Revisions and trailing data | extra incremental updates, bytes after the last end marker, comments and stray bytes between objects | `EOF_COUNT` `TRAILING_DATA` `TAIL_MISMATCH` `GAP_BYTES` |
| Signature container | slot size, byte range coverage, padding, CMS form, missing signature (structure only) | `SIG_COUNT` `SIG_COVERAGE` `SIG_SLOT` `SIG_PADDING` `SIG_CMS` `SIG_MISSING` |
| Duplicate and orphan objects | objects two parsers would read differently, repaired structure | `DUPLICATE_OBJECT` `ORPHAN_OBJECT` `UNREFERENCED_OBJECT` `PARSER_REPAIR` `PARSE_ERROR` |
| Active content and risk paths | scripts, launch actions, attachments, form submit and similar keys | `RISK_KEY` |
| Layout skeleton | a structure that matches no approved template version | `UNKNOWN_TEMPLATE` `NO_POLICY` |
| Boilerplate text | changed fixed text outside the field areas | `BOILERPLATE_MISMATCH` |
| Field rules and expected values | missing field, bad pattern, value not allowed, date out of range, value differs from what the caller expects | `FIELD_MISSING` `FIELD_PATTERN` `FIELD_ENUM` `FIELD_DATE_RANGE` `EXPECTED_MISMATCH` `EXPECTED_MISSING` |
| Fonts, images, content profile | font tables and glyphs, glyph to character mapping, image properties, page operators and their order, resource counts, object budgets, padded streams | `FONT_TABLES` `FONT_GLYPH` `FONT_ERROR` `GLYPH_MAPPING` `IMAGE_PROFILE` `CONTENT_OPS` `CONTENT_LAYOUT` `CONTENT_SIZE` `CONTENT_SEQUENCE` `CONTENT_OPERANDS` `RESOURCE_COUNT` `RESOURCE_UNKNOWN` `OBJECT_BUDGET` `FLATE_PADDING` `FLATE_TRAILING` `HARDENING_ERROR` `HARDENING_INCOMPLETE` |
| Similarity distance | nearest approved version by fuzzy hash, distance reported in `tlshDistance` | `TEMPLATE_HINT` (info) |

Each code is explained in [docs/findings.md](docs/findings.md). The worst finding sets the status
(`PASS`, `QUARANTINE`, `REJECT`). A check that cannot run gives `CHECK_ERROR`, never a pass.
Parsing runs in a child process with memory, CPU and time limits. Verdicts, logs and metrics
never contain field values or document text.

The `signal` says how much a verdict looks like an attack: a level (`critical`, `warning`,
`none`), a handling hint and the categories behind it. sealgate assumes an attacker can get
validly signed documents, so unexpected content inside the signed bytes is critical.
`sealgate signals` reads a stream of verdicts and says whether an attack is suspected
([docs/verdict.md](docs/verdict.md)).

## What it does not do

sealgate does not validate signatures or certificates, does not run files in a malware sandbox,
and does not block, hold, delete or forward anything. `QUARANTINE` is a status, not an action.
Your system decides what to do with the findings and the signal.

## Use cases

- Intake gate in front of a document workflow: verify each file before anything else reads it.
- Upload screening for a portal that accepts a few known kinds of document.
- Batch audit of an archive: run `sealgate verify --jsonl` per file and pipe into `sealgate signals`.
- Regression test for a document generator: fail the build when a change alters its output layout.

## Install

From PyPI. Python 3.12 or newer.

```
pip install sealgate
pip install sealgate-server
```

The same wheels, with their signatures and SBOMs, are attached to each GitHub release. To
install the HTTP service from there, give pip both wheels in one command, because the server
wheel requires the core wheel of the same version:

```
pip install sealgate-<version>-py3-none-any.whl sealgate_server-<version>-py3-none-any.whl
```

## Quick start

From a checkout after `uv sync`. The fixture tool writes genuine files and attack variants of a
made-up "Equipment Inspection Report". `learn` prints one pending candidate id per layout (the corpus has
two). A person approves each one under its own name.

```
mkdir demo && cd demo
uv run python -m sealgate.tools.fixtures corpus
uv run sealgate keygen profile.key
mkdir templates && cp ../examples/templates/inspection-report.yaml templates/
uv run sealgate learn corpus/genuine --id inspection-report --templates templates --profile-key profile.key
uv run sealgate approve --id inspection-report --candidate <candidate-1> --as layout-1 --by "Your Name" --templates templates
uv run sealgate approve --id inspection-report --candidate <candidate-2> --as layout-2 --by "Your Name" --templates templates
uv run sealgate verify corpus/attacks/openaction_00.pdf --expected corpus/attacks/openaction_00.pdf.expected.json --templates templates --profile-key profile.key
```

The verdict is `QUARANTINE` with `RISK_KEY`, `RAW_KEYWORD`, `OBJECT_KEYWORD`,
`UNKNOWN_TEMPLATE` and an informational `TEMPLATE_HINT`, and a `critical` signal. A genuine
file passes with no findings. Exit codes: 0 `PASS`, 10 `QUARANTINE`, 20 `REJECT`, 2 usage or
config error. From Python:

```python
import json
from pathlib import Path
from sealgate import Engine, Settings
from sealgate.matchers import load_library
from sealgate.templates import TemplateStore

store = TemplateStore(Path("templates"), load_library())
engine = Engine(store, Settings(profile_key_path=Path("profile.key")))
pdf = Path("corpus/attacks/openaction_00.pdf").read_bytes()
expected = json.loads(Path("corpus/attacks/openaction_00.pdf.expected.json").read_text())
verdict = engine.verify(pdf, expected=expected)
print(verdict["status"], verdict["signal"]["level"], [f["code"] for f in verdict["findings"]])
```

As a service, with the approved templates mounted read-only. The image runs as uid 10001, so it
must be able to read the secrets. Use mode 0644 only for a local test.

```
mkdir secrets && uv run sealgate-server gen-token --id demo --scopes verify > token.txt
sed -n 2p token.txt > secrets/sealgate_tokens
cp profile.key secrets/sealgate_profile_key && chmod 0644 secrets/*
docker run -d --name sealgate -p 127.0.0.1:8080:8080 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/secrets:/run/secrets:ro" -v "$PWD/templates:/var/lib/sealgate/templates:ro" \
  ghcr.io/d3vl0per/sealgate:<version>
curl -s -H "Authorization: Bearer $(sed -n 1p token.txt)" \
  -F file=@corpus/attacks/openaction_00.pdf \
  --form-string "expected=$(cat corpus/attacks/openaction_00.pdf.expected.json)" \
  http://127.0.0.1:8080/v1/verify
```

`make image` builds it locally as `sealgate:dev`. The web UI is at `http://127.0.0.1:8080/ui`.
TLS is off in the image; [docs/operations.md](docs/operations.md) covers TLS, tokens and sizing.

## Verifying releases

Releases are signed keylessly by the release workflow. SBOM and image provenance
checks: "Verify a release" in [docs/developer-guide.md](docs/developer-guide.md).

```
IDENTITY='^https://github\.com/D3vl0per/sealgate/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
ISSUER=https://token.actions.githubusercontent.com
cosign verify ghcr.io/d3vl0per/sealgate:<version> \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
cosign verify-blob sealgate-<version>-py3-none-any.whl \
  --bundle sealgate-<version>-py3-none-any.whl.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify sealgate-<version>-py3-none-any.whl -R D3vl0per/sealgate \
  --signer-workflow D3vl0per/sealgate/.github/workflows/release.yml
```

## Documentation

[Template format](docs/template-format.md), [verdict and signal](docs/verdict.md), [finding codes](docs/findings.md),
[HTTP API](docs/api.md), [operations](docs/operations.md), [developer guide](docs/developer-guide.md),
[design notes](docs/design.md), [security reports](SECURITY.md), [contributing](CONTRIBUTING.md).

## License

sealgate is source available under the Mozilla Public License 2.0 with the Commons Clause condition.
You may use, modify and run it, and must share changes to sealgate files when you distribute them,
but you may not sell it, including as a paid hosted service built on it
([LICENSE](LICENSE), [design notes](docs/design.md#license)).

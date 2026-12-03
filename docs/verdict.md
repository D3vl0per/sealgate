# Verdict and signal

`Engine.verify` and `sealgate verify` return one verdict per document. It is JSON, versioned
with `schemaVersion: 1`.

| Key | Meaning |
| --- | --- |
| `verdictId` | Random UUID of this verdict. |
| `requestId` | The caller's `expected.requestId`, or null. |
| `status` | `PASS`, `QUARANTINE` or `REJECT`. |
| `templateId`, `templateVersion` | The approved version the layout matched, else null. |
| `sha256`, `size` | Hash and byte count of the input. |
| `skeletonSha256` | Structural fingerprint, null if the file could not be parsed. |
| `tlshDistance` | TLSH distance to the matched (else nearest) version. Informational only. |
| `findings` | List of `{code, severity, check, detail}`. See [findings.md](findings.md). |
| `signal` | The attack signal, see below. |
| `rulesSource` | `store` or `inline`. |
| `rulesDigest` | SHA-256 of the rules that were considered. |
| `durationsMs` | Time per stage. |
| `sealgateVersion` | Package version. |
| `schemaVersion` | `1`. |

A verdict never holds field values or document text. It holds codes, field names, counts,
hashes, sizes and template ids.

## Status

The worst finding severity decides: `REJECT` if any finding is `REJECT`, else `QUARANTINE`
if any is `QUARANTINE`, else `PASS`. `INFO` and `WARN` do not change the status. Intake
problems (empty, too large, bad header, no end-of-file marker) are `REJECT` and stop the run.
Everything else adds findings and the run continues. An internal error or a sandbox failure
becomes `CHECK_ERROR` (`QUARANTINE`), never a pass.

CLI exit codes: 0 `PASS`, 10 `QUARANTINE`, 20 `REJECT`, 2 usage or config error.

## Signal

sealgate does not hold, delete or forward documents. It reports. The `signal` tells a
consuming service how much a verdict looks like an attack.

| Key | Values |
| --- | --- |
| `level` | `critical`, `warning`, `none` |
| `handling` | `malware_analysis`, `human_review`, `caller_error`, `none` |
| `categories` | Attack classes the findings point to. |
| `codes` | Finding codes behind the signal (`INFO` excluded). |
| `suggested` | `halt_releases` for critical, `watch_rate` for warning, else `none`. |

Each code belongs to one category. A policy file gives each category (and optionally single
codes) a level and a handling. The packaged policy is `sealgate/data/signals.yaml`. A code
no category knows is `unclassified` and fails closed (critical, malware analysis). The
level never changes the status.

A failure of the sandboxed worker (check name `worker`) on a request that names a template id
or brings inline rules is critical with malware analysis, whatever its category says. See
Signals and handling in [design.md](design.md).

The model assumes an attacker may obtain validly signed documents. A finding inside the
signed bytes then means the upstream producer can no longer be trusted, so those codes are
critical. Deviations that legitimate variation can also cause warn instead. In short: a
visible content forgery (other fixed text, another line width) gets human review, covert
data gets critical.

`sealgate signals [FILE]` reads verdicts as JSON lines and reports the first critical signal
and whether warnings crossed a rate (`--window` default 200, `--warn-threshold` default 5).
It exits 10 when an attack is suspected. A circuit breaker belongs to the consuming service.

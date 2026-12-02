# Security policy

## Reporting a vulnerability

Report it privately. Do not open a public issue or pull request for it.

Security contact: see repository settings. Use the private vulnerability reporting form on the
repository's Security tab when it is enabled.

Please include:

- the sealgate version (`sealgateVersion` in any verdict) and whether you used the library,
  the CLI, the server or the image
- the template and config you used, with field rules reduced to what reproduces the problem
- a synthetic file that reproduces it, the verdict you got and the verdict you expected

We will reply, agree a fix date with you and credit you in the release notes unless you say
otherwise.

## Supported versions

Only the latest release gets security fixes. There are no backports while the version is 0.x.

## Scope

In scope:

- a crafted PDF that gets `PASS` against an approved template while it carries something the
  checks in the README are meant to catch
- a parser escape from the sandbox limits, or a file that crashes or hangs the engine or the
  server instead of producing `CHECK_ERROR`
- field values or document text that appear in a verdict, log line, metric, span or error
- token or scope bypass, a token accepted from a place the API guide says is refused, or a
  route reachable without the scope it needs
- forged or replayed response signatures or verdict attestations that verify
- script injection in the web UI, or a way around its content security policy
- a release artifact whose signature or provenance verifies but was not built by the release
  workflow

Out of scope:

- signature and certificate trust. sealgate does not validate them by design.
- a file that a person allowed on purpose, for example through `allowedRiskPaths` in an
  approved template
- a server run against the operations guide, such as `auth.mode: none` on a public interface,
  TLS off on an open network, or the metrics port exposed
- a bug in a dependency that sealgate's use does not make exploitable. Report it upstream.

## What not to send

Never send real documents or sensitive values, not even redacted ones. Build the case from the
synthetic corpus (`python -m sealgate.tools.fixtures DIR`) and `sealgate mutate`. If only a real
file shows the problem, describe its structure instead: `sealgate skeleton FILE` prints the
structural fingerprint and `sealgate inventory --profile-key KEY FILE` prints keyed hashes.
Neither prints document text.

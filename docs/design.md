# Design

This file records the main design choices in sealgate and what each one costs.

## Signals and handling

sealgate returns a verdict (`PASS`, `QUARANTINE`, `REJECT`) with findings, and an attack `signal`
with a level, categories and a handling recommendation. What happens next is up to the system
around it. A failed check can mean a damaged file, a new layout version, a caller mistake or an
attack, and the right reaction (stop a release flow, ask a person, send the file to a malware
sandbox, return an error) needs state and permissions that a checking library should not hold.
We also assume an attacker may produce validly signed documents, so a failed check can mean the
upstream producer is compromised.

sealgate does not keep, delete or forward documents, run a circuit breaker, submit files to a
sandbox, or validate certificates and signature trust. Other systems do that. The signature
container checks (padding, byte range coverage, CMS form, missing signature) stay, because they
are structural.

Levels and handling are data in `signals.yaml`, which operators can tune. The level never changes
the status, and unknown codes fail closed. The consuming service owns the breaker, the quarantine
store and the routing. It reads `signal` from each verdict or runs `sealgate signals` over a
stream. Data and layout anomalies go to human review and caller errors back to the caller, so
documents that may hold sensitive values reach a malware sandbox only with cause. A badly tuned level
gives a wrong recommendation but cannot lose a document. The default thresholds need tuning on real
traffic.

## Sandboxed parsing

The calling process never parses a PDF, because parsers are large, handle hostile input and can
crash or blow up on a decompression bomb. For each document it starts
`python -I -m sealgate.worker`, sends the request and PDF bytes on stdin, and reads facts back as
JSON. No file is written. That process start costs time on every document, which the worker keeps
down by importing heavy modules lazily.

`SandboxLimits` caps memory, CPU time, wall-clock time and output size. The child gets its own
network namespace when `unshare` allows it. Whether that works depends on the host: in a container
without user namespaces the default `auto` runs without one, and `network_isolation: required`
turns that into an error. stderr is discarded, because parser messages can quote document content.
Any sandbox failure becomes `CHECK_ERROR` with `QUARANTINE` severity, so a broken parse cannot
pass.

The parent handles only plain data. It computes the keyed hashes for the learned profile itself,
so the profile key stays out of the worker.

## Templates and approval

A template version affects verdicts only after a person approves it. `sealgate learn` adds
`pending` versions, which are ignored when checking. `sealgate approve` makes one `approved` and
records a SHA-256 digest over the version body and the template's policy keys. The learned
hardening profile lives inside the version, so the digest covers it too.

Loading recomputes the digest and refuses a template that does not match. Editing any rule
therefore invalidates every approved version of that template and needs a new review. Even a
small edit needs a new approval, which is intended. The digest covers the template, not the
matcher library: a field that names a library matcher changes meaning when
`engine.matchers_file` changes, and its approval stays valid. The digest is tamper evidence only:
whoever can write the file can recompute it, so the template directory needs file permissions.

The approval is bound to what the reviewer saw. The approve request carries the digest the
reviewer read, and a change in between is refused. Over HTTP the server also records the id of
the token that approved, and a plain template `PUT` cannot approve a version. The approver name
and time are stored as given. See [template-format.md](template-format.md#versions-and-approval)
and [api.md](api.md#reviewing-and-approving-a-candidate).

Templates and config are YAML, loaded with `safe_load` only, because people review them as diffs
and want comments. JSON files still load. Template ids cannot name another path, and writes are
atomic under a lock.

## Template induction

`sealgate induce` drafts a template from at least three genuine samples of one layout, each parsed
in the sandbox. Writing field rectangles by hand is slow, and hand-drawn rects tend to be wrong in
one of two ways: too small cuts real values, too large picks up fixed text and weakens the
boilerplate check.

Text lines are clustered across samples by page, baseline and horizontal overlap. Lines with the
same text in every sample are boilerplate. Lines whose text varies are fields: required if seen in
every sample, optional if seen in at least 20 percent of them. The draft suggests the first
library matcher that accepts every observed value and names each field after the nearest label.
A field's rect grows into free space until it meets another glyph, the page margin, or half the
gap to the next line. It never covers a glyph origin of boilerplate or of another field in any
sample.

Samples of several layouts are grouped by skeleton. Induction stops when there is more than one
group, unless `--largest-group` is given. Without the flag, put each layout in its own directory and induce it separately.
`sealgate learn` induces fields the same way for a new template. For an existing template it keeps
the fields and adds one pending candidate per layout it finds. The output holds no text or values,
and its errors hold counts.

The method is heuristic and tied to pdfminer's line grouping. A value that is the same in every
sample looks like boilerplate, so the samples need to vary. Rects assume single-line values, and
wrapped values are not supported. A person reviews the draft before approval, mostly the matcher
choice, `expected` flags and date windows.

## No values in output

Verdicts, findings, CLI output, logs, metrics, API errors and the UI carry field names, pass or
fail, codes with fixed wording, hashes, sizes, counts and template ids. They do not carry field
values or document text. Verdicts and logs are stored and passed on to other systems. A value in
a verdict would copy document content into each of them.

Matcher reasons are fixed phrases. The worker reports exception class names, and the CLI prints
only the exception type for an unexpected error, without a partial verdict. Learned profiles store
content hashes keyed with HMAC-SHA256 under a deployment secret (the profile key), so a profile
cannot be tested against guessed values. That key has to be backed up: without it, learned
profiles cannot be checked and must be learned again. Tests extract the real values from fixture
documents and assert that none appears in a verdict.

Debugging a failure means reading the field name and code, then opening the document where it is
stored. New checks follow the same rule, and review should reject a detail string built from a
value.

## Response signatures

Responses can be signed with RFC 9421 HTTP Message Signatures and carry an RFC 9530
`Content-Digest`. TLS only protects the connection. A consumer that acts on a stored, forwarded or
proxied verdict needs to know it came from sealgate unchanged and answers the request the
consumer sent rather than an older one. The signature binds the response to the request method,
path, body digest and an optional client nonce. It is off by default, and
[api.md](api.md#response-signatures) has the exact profile.

We wrote one fixed profile ourselves (`sealgate.integrity`, about 550 lines with its key
handling), because the
available libraries do not cover `;req` response signing well. That code is ours to maintain. It is
tested byte for byte against the RFC 9421 Appendix B.2.5 and B.2.6 vectors and pinned with a
golden base string.

The verifier accepts exactly the component set it expects, so a stripped or widened signature
fails. The key's own algorithm decides how a signature is checked, so an Ed25519 public key
cannot be misused as an HMAC secret. `ed25519` is the default, because consumers then hold only a
public key and cannot forge. `hmac-sha256` suits closed setups. Signatures have no `expires`, so a
stored verdict stays verifiable; the live consumer checks freshness at receipt with `created` and
its own nonce.

Auth and admission refusals are signed too. If signing fails, the server sends an unsigned
`500 signing_failed`, so every success is signed. Keys are distributed out of band. A consumer
that relies on signatures must pin "signature required" in its own configuration and treat an
unsigned or invalid response as no verdict, whatever the server says. A proxy that rewrites the
path breaks verification. Key rotation is described in
[operations.md](operations.md#signing-key-rotation).

## Verdict attestations

An attestation is a portable statement that a given PDF was checked against an approved template
by a sealgate version, with a given outcome. A response signature is bound to one request and
meant for one client. An attestation can be stored, forwarded and checked by third parties with
standard supply-chain tools.

It is an in-toto Statement v1 in a DSSE envelope, with our own predicate type
`https://github.com/D3vl0per/sealgate/attestation/verification/v1`. The type lives under the
project repository, so it needs no domain of its own. The format, fields and server options
are in [api.md](api.md#attestations). The subject name is fixed, because the upload filename
may carry sensitive values. The predicate leaves out the approver's name and finding details;
the approval digest identifies the reviewed version. We rejected SLSA Verification Summary
Attestation v1: its required `verifiedLevels` and its PASSED or FAILED result do not fit a
three-state verdict with an attack signal.

Signing is Ed25519 only, with the response signing key. HMAC would let anyone who can check an
attestation also forge one. Attestations are off unless requested, and a client that asks for one
gets the verdict and the attestation wrapped together. The server refuses to attest a check with
inline rules: the caller chose those rules, so a signed PASS would vouch for nothing reviewed.
A signature covers every outcome, so a relying party checks `status`, `rulesSource` and a pinned
`approvalDigest` as well.

There is no transparency log, because a document hash in a public Rekor log reveals that the
document exists and when it was checked. cosign verifies offline with `--insecure-ignore-tlog`,
and a private Rekor is an option for those who need a log. Without one, the time in
`timeVerified` rests on the signer's word. Old attestations stay valid under the old public key,
so consumers keep retired public keys as long as they keep attestations.

## License

sealgate uses the Mozilla Public License 2.0 with the Commons Clause License Condition v1.0,
licensor "The sealgate authors". Anyone may read, use, modify and deploy it, including inside a
company. Selling it, or a service whose value comes substantially from it, needs agreement.
MPL-2.0 file-level copyleft applies to modified files. The root `LICENSE` holds the Commons Clause
followed by the full MPL-2.0 text, `licenses/` holds the two parts separately, and package
metadata uses the id `LicenseRef-MPL-2.0-with-Commons-Clause`. Every source file carries the same
id in its `SPDX-License-Identifier` header, so no file reads as plain MPL-2.0. CI checks the
package copies and the exact header.

We did not choose AGPL-3.0. Its network copyleft does not stop a third party from selling a
hosted service built on the code, and many organisations refuse to run AGPL software at all. No
OSI-approved license can restrict selling.

sealgate is source available. It is not open source as OSI defines it, so we do not call it that.
Some contributors and downstream projects will not accept the Commons Clause. Its "Sell"
definition can be argued about at the edges, so get legal advice before relying on it for a
commercial product.

The license also rules out parts of the OpenSSF baseline. MPL-2.0 with the Commons Clause is
neither OSI nor FSF approved, so OSPS Baseline controls OSPS-LE-02.01 (source code license) and
OSPS-LE-02.02 (license of released assets) cannot be met, and neither can the OpenSSF Best
Practices badge. We accept that in exchange for the no-resale condition.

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

One rule sits on top of the policy: a failure of the sandboxed worker on a template-bound request
is critical with malware analysis. A worker failure is a crash, kill, timeout, memory or CPU
limit, qpdf abort or parse error; its finding (`CHECK_ERROR` or `PARSE_ERROR`) has the check name
`worker`. Failures of the host (`spawn_failed`, `isolation_unavailable`, `cancelled`) keep the
category policy, and a code listed under `codes` in the signal config keeps that entry. A request
is template-bound when it names a template id (also an unknown one) or brings inline rules with at
least one field. Such a
document was expected to be a known, well-formed type, and an attacker who makes the parser fail
on purpose would otherwise hide every other finding behind a warning. Without a template the
category policy stays (`parser_abuse`: warning), because any broken PDF can arrive there. The
rule is `BOUND_WORKER_FAILURE` in `sealgate/signals.py`. Binding is read from the request (a
template id, inline rules, or a store with one template), not from the match, because a worker
that fails gives no skeleton to match.

Whitespace kinds are graded. An unseen NUL or form feed is critical (`GAP_BYTES`), and so is any
unseen whitespace value together with whitespace bytes over the learned budget. An isolated
unseen tab or CR within the budget warns (`GAP_WHITESPACE_KIND`, human review): producers with
optional blocks write them legitimately, and alone they carry little.

Deployments with more than one template should pass `template_id` on every call. An unbound call
whose skeleton matches no version has no policy, so the template-specific checks
(`SIG_MISSING`, the learned gap budget) do not run. The worker-failure rule also needs binding.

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

## Unknown layouts keep their content checks

A document matches an approved version by its skeleton. A small structural change, such as one
new catalog key in an incremental update, gives a new skeleton. Before, such a document got only
`UNKNOWN_TEMPLATE`, a warning for human review, and every hardening finding it would otherwise
have had was hidden. An attacker could hide non-zero signature padding or bytes after a stream's
compressed data that way, and lower the signal from malware analysis to human review.

When no approved version matches, sealgate now runs the hardening checks that do not depend on
the layout against the nearest approved version of the policy template that has a profile (by
TLSH). These are the revision count and tail (`EOF_COUNT`,
`TAIL_MISMATCH`), parser repairs, hidden bytes (`GAP_BYTES`, `FLATE_TRAILING`,
`FLATE_PADDING`), stream encodings and container budgets, unreferenced objects and the
signature container. Their findings carry the check name `hardening-nearest`.

Only the policy template's own versions are candidates. A profile of another template is never
used: an attacker could shape the TLSH of a document toward the most lenient profile, and a
genuine document would be judged by a profile learned from another document type. When there is
no policy template, or none of its versions has a profile, the checks that need no profile still
run: bytes after compressed data, a stream over the hard decode cap, the shape of the signature
container, and any collector that failed on the document (`HARDENING_INCOMPLETE`). A matched
version without a profile gets the same.

Resource, font, content and object kind checks are left out, because a new layout differs there
by design. A content change hidden behind a skeleton change therefore still shows only as
`UNKNOWN_TEMPLATE`, and the document is quarantined until a person approves a version learned
from genuine samples. The cost of the subset: the first documents of a legitimate new version
from a changed producer can get a stronger signal than before, for example `FLATE_PADDING`
when the compression level changed. We accept that.

## Covert capacity per file

The hardening profile bounds where a genuine-looking file can carry extra bytes. What is left
for one file, after the version 11 budgets, as an upper bound from the learned slacks of the
synthetic test corpora (the fuzz seed layouts, 8 samples each):

| Channel | v1 | v2 (object streams) | signed | variable font | unmatched layout |
|---|---|---|---|---|---|
| Trailer `/ID` values (form pinned) | 32 B | 32 B | 32 B | 32 B | 32 B |
| Stray bytes and spelling slack | 20 B | 20 B | 20 B | 20 B | 20 B |
| Separators off the producer's pattern (file and page content) | 8 B | 8 B | 8 B | 8 B | 8 B |
| Role byte slack of unpinned roles | 50 B | 66 B | 50 B | 50 B | 50 B |
| Superseded bodies | 0 | 0 | 16 B | 0 | 0 |
| Signer certificate and CMS container | 0 | 0 | 64 B | 0 | 0 |
| ToUnicode text around the map | 0 | 0 | 0 | 8 B | 0 |
| Whitespace and comments per variable form | 8 B | 8 B | 8 B | 8 B | 8 B |
| Roles the nearest version lacks | 0 | 0 | 0 | 0 | 256 B |
| Total hidden | 118 B | 134 B | 198 B | 126 B | 374 B |
| Visible metadata: variable strings (each, over the longest sample) | up to 32 B or 2x, at most 256 B | same | same | same | same |
| Unverified new glyphs, no reference font (per new character, plus 384 B once) | about 440 B | same | same | same | same |
| Varying page instructions outside fields (over the largest sample) | 64 B | 64 B | 64 B | 64 B | 64 B |
| Instruction operands that vary between the samples (pages, field blocks, forms) | about 3.3 bits per digit, one more integer digit | same | same | same | same |
| Font tables that follow the glyph set (cmap, post), over the largest sample | 25 percent + 8 B | same | same | same | same |
| OpenType layout tables that vary between the samples (warning at learn and check) | their full size, bounded per table at the largest sample x 1.5625 + 8 B, never above the reference font's size (GPOS 940 + GSUB 390 + GDEF 62 = 1392 B on the test producer, from samples of 596, 244 and 34 B) | same | same | same | same |
| Rounding step on fractional positioning numbers (`Td`, `Tm`, `cm`, `re`, path operators) | about 1.58 bits each, at most 32 per document (more: warning) | same | same | same | same |
| Document dates (Info, XMP, signing time): a year before the samples' earliest to the verify date | log2 of the window in seconds, 26 bits for two years | same | same | same | same |
| Decimal numbers at a path where every sample had the same places | 1 bit per number ending in a zero | same | same | same | same |
| FontDescriptor entries derived from the program | within one unit of the last digit, about 1.6 bits each | same | same | same | same |
| Visible metadata: allowlisted keys no sample had (warning) | 256 B per Info string | same | same | same | same |

The role slack is 8 bytes or 2 percent per role that is not pinned whole (`/Font`,
`/FontDescriptor`, the trailer, page content dictionaries, object and xref streams); its
values keep their shapes, so most of it is only reachable through separators, which have
their own bound. Comments are pinned on these layouts. Variable strings are counted apart:
readers show them (the document properties), and each keeps the samples' charset. Variable forms (a stamp, a code) keep their operators,
operand digits and comments; their drawing operators may be 25 percent more, which draws
visibly. Pinned values, fonts bound to their program and the producer's table layout,
widths in the producer's spelling, stream encodings at the producer's zlib level and wrapper
layouts leave no room there. A producer whose samples vary more gets more room in the same
places: the profile learns from the samples and adds only the slack above.

Not counted: inside a Type 1 or CFF program that varies, a 2 percent size slack (their
tables are not read).

Unverified new glyphs: without a reference font, a character no sample used brings a glyph
no sample had, and nothing says what it should look like. Its outline and hinting program
can carry data within the budget learned from the samples' glyphs (`FONT_GLYPH_UNVERIFIED`):
a new glyph may have as many points as the most of 1.25 times the largest sample glyph
and 128, as many contours as the most of the samples' largest and 8, and the new glyphs as
many bytes of hinting each on average as the most of the samples' mean and 128, one of
them up to the most of the samples' largest program and 512; all new glyphs together at
most twice the samples' largest glyph per new character. The samples' `maxp` maxima count
only for a producer that derives `maxp` from the subset (a subset that copies the full
font's `maxp` would allow some 850 points). The base is every glyph of the samples'
programs, drawn or not. Two or three samples show few glyphs, so the fixed floors keep
genuine new characters from warning. With the floors, a new character admits about 440
bytes of data (128 points at about 19.4 free bits each, some 310 bytes, plus 128 bytes of
hinting), plus up to 384 bytes of hinting once per document. Glyphs a subsetter keeps
through the document font's own GSUB from a glyph the document draws (a ligature, an
alternate) count as new glyphs the same way, against the budget of the document's new
characters. A program must be a well-formed
instruction stream without pushes dropped at once, but push instructions take any bytes
and the values can be consumed by instructions with no visible effect. A document whose
text uses no new character has none. `--reference-font` closes the channel: every glyph must then be the
reference font's glyph for its character.

A file whose skeleton matches no approved version keeps the tight checks of everything the
nearest version has (roles, fonts, page content, header, separators). Only new roles share
256 bytes, and it is quarantined for human review in any case.

## Byte accounting

Every byte of a structure sealgate parses is in one of four classes: (a) pinned or hashed,
equal to the samples' or the reference font's; (b) recomputed or derived and compared;
(c) bounded by a row of the capacity table above; (d) critical. The freedom column says what
a writer may still choose.

| Structure | Bytes | Class | Freedom |
|---|---|---|---|
| sfnt directory | tags, order, offsets, lengths, checksums, font checksum, padding | b | none: layout learned, checksums recomputed, padding zero |
| sfnt directory | searchRange, entrySelector, rangeShift | b | none: derived from numTables |
| Any table, producer whose samples recompile byte for byte (fontTools) | every byte is a field (decompile, compile, compare) | b | the field values, per row below |
| head | version, revision, magic, flags except bit 1, units, macStyle, PPEM, direction hint, data format | a | none (fewer than 3 samples: reference or samples' value) |
| head | flags bit 1, indexToLocFormat, font box | b | none when the samples recompute exactly, else within the samples' and reference's extremes (c) |
| head | created; modified | a | none; a producer that stamps on save (samples differ, or head recompiles byte for byte): modified from the samples' earliest to the verify date (c) |
| hhea, maxp | every field | a or b | metrics and maxima recomputed from the glyphs (numberOfHMetrics: the glyph count or the compacted count), the rest pinned |
| OS/2 | every field, bytes past the version's size | a or b | first and last character, Unicode and code page ranges, average width and context recomputed from the subset (ranges: within the samples' and reference's bits), the rest pinned |
| OS/2 | Unicode and code page range bits | c | a bit the samples and reference set may be cleared: 8 to 16 B at most |
| name | records and the bytes between them | a | the reference's or samples' records; only a 6 letter subset prefix (the font's tag) on name IDs 1, 4 and 6 |
| name | which known records, how many times | c | a record may be left out or repeated within the table size: about 10 B |
| post | header | a | none |
| post format 2 | glyph names | a | a known glyph keeps its name; a glyph the samples or reference did not name: a name the glyph list reads as its own character (a ligature or component: as at most 4 characters), glyphNNNNN or .notdef, no dot suffix |
| cmap | version 0, records, subtable lengths | b | none |
| cmap | subtable language fields | a | 0 or the samples' values |
| cmap | bytes no record reaches (format 2, 4 and 14 gaps included) | d | none |
| cmap | mapping values and size | c | within the size row |
| glyf | glyph identity: points, flags, contours, components, program, metrics | a | known glyphs none; new glyphs without a reference font (c) |
| glyf | encoding of a known glyph | a or b | the samples' or reference's bytes, or fontTools' packing for a producer that packs so |
| glyf | stored glyph box | b or a | the points' box, the reference's box, or (no reference) the samples' deviation (c) |
| glyf, loca | span padding, bytes past the last glyph | d | up to 3 zero bytes |
| hmtx | per glyph metrics | a | part of the glyph identity |
| fpgm, prep, cvt | whole table | a | none |
| gasp | whole table | a | pinned when constant, else the size row (c) |
| kern, hdmx, vmtx, LTSH, VDMX | bytes outside fields | d | none (round trip) |
| kern, hdmx, vmtx, LTSH, VDMX | values (VDMX per ratio range and record, kern per subtable header) | a | reference: equal per glyph; else size no larger than the samples' (c) |
| kern, hdmx, VDMX | which reference records are present | c | a record of the reference may be left out (membership only): 1 bit per record |
| GDEF, GPOS, GSUB, MATH, BASE, JSTF | whole table | a or c | subset fonts: never pinned, their full size (the samples' largest grown with the glyph count bound squared, never above the reference's table; capacity row, a warning at learn and check); whole programs: pinned when at least 3 samples agree. Not recomputed: the verifier holds no reference program |
| glyph order | order of glyph ids | b | the producer's trait: by code, by first use, or the reference's order |
| undrawn glyphs | glyphs no text draws | a | sample glyphs (or a hinting-stripped sample glyph) or the GSUB closure of drawn glyphs: under a pinned GSUB, glyphs the reference's GSUB substitutes in, or (no reference) new glyphs within the unverified glyph budget; their number within the glyph count row (c) |
| ToUnicode | codespace, entries | a or b | codespaces the samples'; each entry binds a glyph; block counts match their entries, no code twice; entries for codes without a glyph are exactly those codes (one byte codespace); text around the map (c) |
| FontDescriptor | Ascent, Descent, CapHeight, XHeight, ItalicAngle, FontBBox, MissingWidth, AvgWidth, MaxWidth | b, a or c | derived from the program where the samples are (within one unit of the last written digit), else pinned when 3 samples agree, else digit shapes |
| simple font | FirstChar, LastChar | b | the /Widths length gives their difference |
| page content | operator sequence, pinned operands, comments | a | none |
| page content | every operand but shown text, field blocks included | a or c | names: the samples' at that position (several resource names: a resource of that category, no longer); numbers: digit shapes and decimal places (one rule everywhere), a value constant in every sample (at least 3) pinned, a change warns; a field's property list (BDC, DP) by its shape |
| page content | shown text in fields; varying instructions | c | field budget; 64 B over the largest sample (text outside fields over it: a warning) |
| inline image | dictionary spelling with the delimiter before EI, filters, geometry | a | none |
| JPEG (image XObject, inline) | marker segments a decoder does not need (APPn, COM, ...) | a or c | the samples' markers only, per varying image profile (fixed images lend none); pinned when every sample wrote them the same, else at most the samples' largest per marker |
| inline image | data | b | every filter has an exact end (A85 `~>`, AHx `>`, Flate, RunLength 128, LZW 257, DCT a marker walk to EOI) with nothing after; CCITTFax refused; encoded bytes within the samples' size; the pixels of a varying image (c) |
| form XObject | operators, operands, digit shapes, comments | a | names as page content; drawing operators up to 25 percent more, size 64 B more (c) |
| xref streams | predictor, columns, PNG row filter bytes, object stream indexes | a or b | the producer's; indexes derived from the object stream |
| xref, object streams, trailer | entries, separators, whitespace, stray and superseded bytes | b or c | the gap rows of the capacity table |
| xref streams | type 1 entry offsets | c | an offset may point at the end of line before its object, which readers accept: 1 bit per entry, under 1 B for the test layouts; not yet checked |
| signature | signed attributes | a, b or c | content type and message digest derived, others pinned when 3 samples agree, signing time a date row; unsigned attributes bounded |
| signature | values after the first in a signed attribute's SET OF | c | within the CMS container slack (64 B) |
| signature | signer certificate, chain | a or c | with `pinSignerCerts` the samples' certificates and chains (an unseen signer certificate warns: `SIGNER_CERT_UNSEEN`); without it the certificates are bound by the signature validator outside sealgate, the chain pinned when 3 samples agree |
| numbers in roles | decimal places | a or c | every sample with D places: exactly D, or fewer without a trailing zero |
| Info and catalog | keys | a | allowlisted metadata keys no sample had: a warning, values within their rules (page label prefixes 64 B in all) (c) |
| Info and catalog | dates | c | length and form pinned, value from a year before the samples' earliest to the verify date; a date that is no calendar date is critical |
| any other byte | | d | none |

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

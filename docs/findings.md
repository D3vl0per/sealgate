# Finding codes

This file is generated. Do not edit it by hand.
Run `uv run python scripts/gen_findings_doc.py` after changing `signals.yaml`,
`CATEGORY` in `sealgate/signals.py` or the meanings in the script.
`make lint` fails when the file is out of date.

Level and handling come from the default policy in `sealgate/data/signals.yaml`.
A policy file given in the settings can change them. See [verdict.md](verdict.md)
for how codes become a signal.

`TEMPLATE_HINT` (severity INFO) is not listed. It names the nearest known template
version and never counts toward the signal.

`FONT_GLYPH_UNVERIFIED` with severity INFO never counts toward the signal: a subset font has
glyphs no sample had, for characters no sample showed, and the template has no reference
font for the family, so the glyphs cannot be verified. When the new glyphs exceed what the
samples' glyphs bound (count, points, contours, program, box, bytes), it has severity
QUARANTINE and the level below. See the template format.

`UNSEEN_METADATA_KEY` is a warning: the producer may start writing a harmless metadata key.
The allowlist is `METADATA_ALLOWLIST` in `sealgate/hardening/facts.py`; each key has a value
rule (text of at most 256 bytes, a language tag, booleans, the PDF 32000 names), and a value
outside its rule, an indirect value or any other unseen key stays critical (`OBJECT_BUDGET`).
`allowUnseenMetadataKeys: false` in a version's profile makes them critical. See the template
format.

`SIGNER_CERT_UNSEEN` is a warning: with `pinSignerCerts` the issuer's signer certificates
are pinned, and a renewed certificate under a known chain goes to human review. A certificate
under a chain no sample had stays critical (`SIG_CMS`).

`BOILERPLATE_MISMATCH` and `CONTENT_OPERANDS` are warnings by design: a visible change to the
fixed text or graphics is a content forgery that goes to human review. Covert data is critical.

`CHECK_ERROR` and `PARSE_ERROR` with the check name `worker` report a failure of the
sandboxed worker. On a request bound to a template (a template id or inline rules with a field)
they are critical with malware analysis, unless the failure is the host's (`spawn_failed`,
`isolation_unavailable`, `cancelled`) or the code has its own entry in the signal config.

| Code | Category | Level | Handling | Meaning |
| --- | --- | --- | --- | --- |
| `EXPECTED_MISSING` | caller_contract | none | caller_error | The caller did not supply a value for a field that must be cross-checked. |
| `EXPECTED_MISMATCH` | data_anomaly | warning | human_review | A field value differs from the value the caller supplied. |
| `FIELD_DATE_RANGE` | data_anomaly | warning | human_review | A date is outside the allowed window (too old, too far ahead, too early). |
| `FIELD_ENUM` | data_anomaly | warning | human_review | A field value is not one of the allowed values. |
| `FIELD_MISSING` | data_anomaly | warning | human_review | A required field has no text in its rectangle. |
| `FIELD_PATTERN` | data_anomaly | warning | human_review | A field value fails its pattern, length, script, host or date format rule. |
| `CONTENT_LAYOUT` | issuer_content | critical | malware_analysis | Page content has a different layout of drawing instructions than learned. |
| `CONTENT_OPS` | issuer_content | critical | malware_analysis | Page content uses an operator that the learned samples never used, or an operator with operands its definition does not take. |
| `CONTENT_SIZE` | issuer_content | critical | malware_analysis | Page content is larger than the learned samples allow. |
| `ENCRYPTED` | issuer_content | critical | malware_analysis | The file is encrypted and the template does not allow that. |
| `FILE_SIZE` | issuer_content | critical | malware_analysis | The file size is outside the range of the learned samples. |
| `FLATE_PADDING` | issuer_content | critical | malware_analysis | A stream is compressed far larger than its data needs, or encoded differently from the producer's encoder, which points to padding or a covert choice. |
| `FLATE_TRAILING` | issuer_content | critical | malware_analysis | Bytes follow the end of a stream's compressed data. |
| `FONT_ERROR` | issuer_content | critical | malware_analysis | A font program could not be read for comparison. |
| `FONT_GLYPH` | issuer_content | critical | malware_analysis | A glyph in an embedded font differs from the reference font or from the glyph the samples showed for the same character, or no code maps it. |
| `FONT_TABLES` | issuer_content | critical | malware_analysis | A font program differs from the learned one in its tables, has bytes its glyphs do not use, has checksums or a table layout its writer would not leave, or the font's widths do not follow it or are not written the producer's way. |
| `GAP_BYTES` | issuer_content | critical | malware_analysis | Comments, stray bytes, extra whitespace or other syntax room exceed what the samples had, separators are not spelled the producer's way, or pinned comments, the header, the /ID form, old bodies, xref rows or generation numbers changed. |
| `GLYPH_MAPPING` | issuer_content | critical | malware_analysis | A glyph shape maps to a different character than in the learned samples, or the text map has more entries that no glyph uses than the samples had. |
| `HARDENING_INCOMPLETE` | issuer_content | critical | malware_analysis | A hardening check could not read this document, so its checks did not run. |
| `IMAGE_PROFILE` | issuer_content | critical | malware_analysis | An image differs from the learned profile (size, depth, color space, filter). |
| `OBJECT_BUDGET` | issuer_content | critical | malware_analysis | The count, written size or value shape of an object is outside the learned budget of its kind or structural role, or a pinned value changed. |
| `OBJECT_KEYWORD` | issuer_content | critical | malware_analysis | A risky name was found inside an object, including objects in object streams. |
| `RAW_KEYWORD` | issuer_content | critical | malware_analysis | A risky name appears in the raw file syntax outside stream bodies. |
| `RESOURCE_COUNT` | issuer_content | critical | malware_analysis | The number of embedded resources of a kind is outside the learned range. |
| `RESOURCE_UNKNOWN` | issuer_content | critical | malware_analysis | An embedded resource is not in the learned samples, or uses an unseen encoding. |
| `RISK_KEY` | issuer_content | critical | malware_analysis | A risky dictionary key (script, launch, attachment, form submit and similar) is present. |
| `SIG_CMS` | issuer_content | critical | malware_analysis | The signature's CMS structure or sub-filter differs from what the samples had, or its certificates or revocation data differ in count, size or chain. |
| `UNREFERENCED_OBJECT` | issuer_content | critical | malware_analysis | An object exists that nothing in the document references. |
| `BOILERPLATE_MISMATCH` | layout_drift | warning | human_review | The fixed text outside the field rectangles differs from the approved text. |
| `NO_POLICY` | layout_drift | warning | human_review | No template could be chosen to apply field rules. |
| `UNKNOWN_TEMPLATE` | layout_drift | warning | human_review | The structure matches no approved template version. |
| `BAD_HEADER` | parser_abuse | warning | malware_analysis | The file does not start with the PDF header at offset 0. |
| `CHECK_ERROR` | parser_abuse | warning | malware_analysis | A check failed to run (sandbox limit, timeout or internal error). The run fails closed. |
| `EMPTY` | parser_abuse | warning | malware_analysis | The file has no bytes. |
| `HARDENING_ERROR` | parser_abuse | warning | malware_analysis | The profile cannot be used: another key, no key, or an unsupported version. |
| `NO_EOF` | parser_abuse | warning | malware_analysis | The file has no end-of-file marker. |
| `PARSE_ERROR` | parser_abuse | warning | malware_analysis | The sandboxed parser could not read the document. |
| `TOO_LARGE` | parser_abuse | warning | malware_analysis | The file is larger than the configured limit. |
| `DUPLICATE_OBJECT` | parser_differential | critical | malware_analysis | Two bodies exist for one object number inside one revision. |
| `ORPHAN_OBJECT` | parser_differential | critical | malware_analysis | An object body exists that the cross-reference does not list. |
| `PARSER_REPAIR` | parser_differential | critical | malware_analysis | The parser had to repair the file structure (for example a rebuilt cross-reference). |
| `CONTENT_OPERANDS` | profile_deviation | warning | human_review | A pinned operand of a drawing instruction differs from the learned one (a visible change such as a line width), or a field text operand has more digits than the samples had. |
| `CONTENT_SEQUENCE` | profile_deviation | warning | human_review | The order of page drawing instructions differs from the learned template. |
| `FONT_GLYPH_UNVERIFIED` | profile_deviation | warning | human_review | New glyphs of a subset font without a reference font exceed what the samples' glyphs bound. |
| `GAP_WHITESPACE_KIND` | profile_deviation | warning | human_review | A tab or CR the samples never had, within the whitespace budget. |
| `SIGNER_CERT_UNSEEN` | profile_deviation | warning | human_review | A signer certificate no sample had, in a template that pins signer certificates (pinSignerCerts); the chain is known. |
| `UNSEEN_METADATA_KEY` | profile_deviation | warning | human_review | A harmless metadata key no sample had (Info /Title, /Author, /Subject, /Keywords, /Trapped; catalog /Lang, /PageLabels, /MarkInfo, /ViewerPreferences) whose value keeps to its rule. |
| `SIG_MISSING` | signature_absent | critical | human_review | Fewer signature values than every approved version expects. |
| `EOF_COUNT` | transit_tamper | warning | malware_analysis | The number of end-of-file markers differs from the learned samples. |
| `SIG_COUNT` | transit_tamper | warning | malware_analysis | The number of signature fields or byte ranges differs from the learned samples. |
| `SIG_COVERAGE` | transit_tamper | warning | malware_analysis | A signed byte range does not start at 0 or does not end where a revision ends; without a profile, also when the last signature does not reach the end of the file. |
| `SIG_PADDING` | transit_tamper | warning | malware_analysis | The signature value has non-zero bytes after its CMS data, or no readable CMS data. |
| `SIG_SLOT` | transit_tamper | warning | malware_analysis | The reserved signature slot is malformed or has a size the samples never had. |
| `TAIL_MISMATCH` | transit_tamper | warning | malware_analysis | Bytes after the last end-of-file marker differ from the learned tail. |
| `TRAILING_DATA` | transit_tamper | warning | malware_analysis | More than two non-whitespace bytes follow the last end-of-file marker. |

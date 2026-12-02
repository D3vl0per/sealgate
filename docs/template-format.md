# Template format

A template describes one document layout: where the variable fields sit, what each
field may contain, and which structural versions of the file are approved. Templates are
YAML files named `<id>.yaml` in one directory. JSON files are accepted too (YAML reads
JSON), and a JSON template is rewritten as YAML the next time the store saves it.

The example `examples/templates/inspection-report.yaml` is a complete template for the
synthetic corpus.

## Template keys

| Key | Type | Default | In digest | Meaning |
| --- | --- | --- | --- | --- |
| `id` | string | required | no | 2 to 63 characters of `a-z`, `0-9`, `-`; starts with a letter or digit. Must equal the file name without extension. |
| `description` | string | none | no | Free text for people. |
| `fields` | list | `[]` | yes | Field rules, see below. |
| `matchers` | mapping | `{}` | yes | Matchers defined for this template. They add to the library and win on a name clash. |
| `matcherDefaults` | mapping | `{}` | yes | Defaults applied to every matcher of this template (for example `scripts`). They win over the library `defaults`. |
| `allowedRawKeywords` | list of strings | `[]` | yes | Risky names (such as `JS`) that may appear in the file syntax without a finding. Leave empty unless every genuine file has them. |
| `allowedRiskPaths` | list of strings | `[]` | yes | Risky dictionary key paths that may exist without a finding. |
| `allowEncrypted` | bool | `false` | yes | Accept encrypted files. Must be `true` or `false`. |
| `fieldChecks` | bool | `true` | yes | Must be `true` or `false`. Run field, boilerplate and cross-check rules. With `false` those are skipped; structural and hardening checks still run. |
| `versions` | list | `[]` | body of each version | Layout versions, see below. |

Keys that are in the digest are listed in `sealgate.templates.POLICY_KEYS`. Changing any
of them after approval invalidates every approved version of the template.

## Field keys

```yaml
fields:
  - name: inspection_date
    rect: [398, 696, 148, 22]
    required: true
    matcher: date_iso
    maxAgeDays: 30
    expected: false
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `name` | string | required | Field name. See naming rules below. |
| `rect` | `[x, y, w, h]` | required | Rectangle in PDF points. See the coordinate rules below. |
| `required` | bool | `false` | A required field with no text gives `FIELD_MISSING`. |
| `expected` | bool or mapping | `false` | `true`: the caller must supply this field's value and it is compared (`EXPECTED_MISSING`, `EXPECTED_MISMATCH`). A mapping `{normalize: [...]}` also sets the normalize steps used for that comparison. |
| `matcher` | string or mapping | none | Name of a matcher, or an inline matcher. An inline mapping may name a `base` matcher and override its keys. |

A field with no `matcher` and no `pattern` is checked only for length (`maxLength`,
default 200), invisible characters and mixed scripts.

### Inline overrides

These keys can sit directly on a field. They override the matcher for this field only.

| Key | Type | Meaning |
| --- | --- | --- |
| `pattern` | regex string | Replaces the matcher's `regex`. |
| `maxLength` | positive integer | Maximum length after NFC normalisation. |
| `enum` | list of strings | The value must be exactly one of these. |
| `hosts` | list of strings | Allowed hosts for URL values. |
| `maxAgeDays` | integer or null | Oldest allowed date, in days before today. |
| `date` | strptime string | Date format. A mapping is allowed in matchers, not on the field. |
| `scripts` | list of Unicode script names, or `any` | Scripts the letters may come from. |
| `mixedScripts` | bool | Allow letters from several scripts in one value. |
| `allowedScriptMixes` | list of lists | Script groups that may mix even when `mixedScripts` is false. |
| `joiners` | bool | Allow zero-width joiners in `{J}` positions. |

### Field naming rules

- Use lowercase letters, digits and `_`, for example `site_code`. Induced names follow this.
- Names must be unique in a template. Validation refuses a duplicate name.
- The name appears in findings, logs and caller requests, so never put sensitive values or a
  value into a name.
- The caller's `expected.fields` keys are these names.

### Rect coordinate system

- `rect` is `[x, y, width, height]` in PDF user space points (1/72 inch). All four are
  finite numbers, and width and height are greater than zero. Validation refuses anything else.
- The origin is the bottom left corner of the page. `y` grows upward.
- A glyph belongs to a field when the origin of the glyph (its left end on the baseline)
  lies inside the rect, edges included. A glyph whose body reaches into the rect but whose
  origin is outside does not count.
- The first matching field wins. Glyphs in no rect form the boilerplate text, which is hashed.
- A rect has no page number. It is tested on every page.
- Text in a rect is ordered by baseline from the top, then by x. A gap wider than a quarter
  of the font size becomes a space. A new baseline becomes a line break. Whitespace is then
  collapsed.

## Matcher library

The packaged library is `sealgate/data/matchers.yaml`. A settings file can point to another
one (`matchers_file`). Approval digests do not cover the library. Changing `matchers_file`, or
a matcher in it, changes what named matchers accept without invalidating any approval. Treat
the library file like the templates: review changes and protect it with file permissions. A
library has two top-level keys.

```yaml
defaults:
  scripts: [Latin]
  mixedScripts: false
  allowedScriptMixes:
    - [Han, Hiragana, Katakana]
    - [Hangul, Han]
  joiners: false
matchers:
  asset_tag:
    description: Asset tag, "AT-" and six digits
    regex: "AT-[0-9]{6}"
    maxLength: 9
    normalize: [trim]
```

| Matcher key | Meaning |
| --- | --- |
| `description` | Text for people. |
| `regex` | Must match the whole value. Syntax of the `regex` module. Every match has a 50 ms timeout. |
| `maxLength` | Checked first. Default 200. |
| `normalize` | Steps applied to both sides of the cross-check. Default `[nfc, collapse_ws, casefold]`. |
| `date` | Mapping with `format` (strptime, or `yyyy`, `MM`, `dd` style), `maxAgeDays`, `maxFutureDays` (default 1), `minYear`. |
| `hosts` | Allowed URL hosts. A host matches itself and its subdomains. An empty list allows no host. Only values that start with `http://` or `https://` are checked. |
| `enum` | Allowed values. |
| `scripts`, `mixedScripts`, `allowedScriptMixes`, `joiners` | As in the field overrides. |

Regex placeholders are expanded from `scripts` before compiling:

| Placeholder | Meaning |
| --- | --- |
| `{L}` | A letter of the configured scripts. |
| `{Lu}` | A capital letter. For scripts without case it means any letter of the script. |
| `{M}` | A combining mark (default-ignorable code points excluded). |
| `{J}` | Zero-width joiners. Empty unless `joiners` is true. |

Normalize steps: `nfc`, `trim`, `collapse_ws`, `casefold`, `lower`, `upper`,
`strip_diacritics`, `digits_only`.

If a regex has a named group `date`, only that group is parsed as the date. This allows a
date inside a longer value.

Every rule is resolved and compiled when the template loads. An unknown matcher, bad regex,
unknown script or unknown normalize step makes the template invalid. Reason codes in findings
are fixed phrases such as `too long` or `mixed scripts`. They never hold the value.

## Versions and approval

Each entry in `versions` is a layout version.

| Key | Meaning |
| --- | --- |
| `id` | Unique in the template. Candidates are named `cand-<8 hex of skeleton>`. |
| `status` | `pending` or `approved`. Pending versions have no effect on verdicts. |
| `skeletonSha256` | Hash of the structural fingerprint. A document matches a version by this hash. |
| `boilerplateSha256` | Hash of the text outside all field rects, whitespace collapsed. |
| `tlshReference` | TLSH hash of the first sample, for the informational `tlshDistance`. |
| `sampleCount` | Number of samples in the group. |
| `hardening` | The learned profile, see below. Optional. |
| `approval` | `{by, at, digest}`. Present on approved versions only. |

Workflow:

1. `sealgate induce` drafts a template from at least three samples (optional).
2. `sealgate learn` groups the samples by skeleton and adds one pending candidate per group.
   Candidates that are already known are kept as they are.
3. A person reviews the template and runs `sealgate approve --id ID --candidate cand-xxxx
   --as v1 --by NAME`.
4. Approval writes `approval.digest`: a SHA-256 over the version body and the policy keys
   listed above. The approver name and time are recorded as given. They are not verified.
5. Loading a template recomputes every digest and refuses a mismatch. Editing a field rule,
   a matcher or an allowlist after approval therefore breaks all approved versions. Re-approve
   after a review.

The digest detects accidental and silent edits of an approved template. Someone who can
write the file can also recompute the digest, so protect the template directory with file
permissions.

## Hardening profile

`versions[].hardening` is written by `sealgate learn` and is not meant to be edited by hand.
Editing it breaks the digest, and a hand-written profile would not match what the
checks measure.

It holds what the samples had in common: end-of-file markers and tails, signature container
shape, pinned resources by hash, count and size ranges, font glyph and table hashes,
content instruction sequences and file size ranges. Content hashes are keyed with HMAC under
the profile key (`sealgate keygen`), so a profile cannot be tested against guessed data. A
profile learned with one key is refused under another (`HARDENING_ERROR`).

## Known limitations

- Induced rects assume single-line values. A value that wraps onto a second line is not
  supported: the second line falls outside the rect or is read as boilerplate.
- A field whose text is the same in every learning sample is treated as boilerplate, not as
  a field. Learn from enough varied samples. Three is the minimum and more is better.
- Fonts pinned by hash in a learned profile make any font re-serialisation a finding, even
  when glyphs are identical. A producer that re-saves fonts needs a new version.
- Inline rules passed to `Engine.verify(templates=...)` go through the same validation as
  stored ones, including digest checks. The verdict reports `rulesSource: "inline"` so a
  consumer can see which rules ran.
- A rect applies to every page, and one value is read per rect.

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
| `pinSignerCerts` | bool | `false` | no | Must be `true` or `false`. Learning pins the samples' signer certificates and certificate chains in each profile: a signer certificate no sample had is `SIGNER_CERT_UNSEEN` (a warning), a chain no sample had stays critical (`SIG_CMS`). The signer is found by issuer and serial number or by key identifier; a signature whose signer certificate is not among its certificates is `SIGNER_CERT_UNSEEN` too, and learning refuses the option when a sample's signature carries no signer certificate. Recommended when the issuer's certificate is stable; closes the certificate bytes channel. Set it with `learn --pin-signer-certs` or the `pinSignerCerts` form part of the learn API. A refresh that adds certificates loosens. |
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
content instruction sequences, file size ranges, the decoded size of object and xref streams
(`containerMaxDecodedBytes`) and a budget for bytes outside objects (`gaps`). Content hashes are
keyed with HMAC under the profile key (`sealgate keygen`), so a profile cannot be tested against
guessed data. A profile learned with one key is refused under another (`HARDENING_ERROR`). The large per glyph
sets a reference font brings (glyph encodings, order, names, table values, boxes) keep 32 bits
of the keyed hash and post names 16 bits, so a profile stays small; without the key no
collision can be aimed at. The glyph order and names are kept only when the samples' producer
keeps the reference order or writes post names, the per glyph table values only when the
samples have such tables.

`gaps` is positive accounting against the reader's view. qpdf's own xref table says which
body each object number uses, and qpdf's raw stream length says where each stream ends. The
scan accepts only that: the header line, the bodies the reader uses, each chain xref table
with its trailer closed by one `startxref` and one `%%EOF`, one `startxref` after an xref
stream, and inside object streams the members the reader takes from them. Everything else
counts:

- `commentBytes`, `strayBytes` and `whitespaceBytes` (whitespace beyond two bytes per run, and
  all whitespace inside a hex string). Slack: 16 bytes over the largest sample for each (no
  share of the sample value). Stray bytes include objects, tables, trailers and
  `startxref` lines off the chain, a section no `startxref` and `%%EOF` close, in-use rows that
  land on no object, a second row for one object in one section, a row that places at top
  level an object the reader takes from an object stream of the same or an older section, the
  whitespace between a row's offset and the object header it lands on, a row for an object
  stream slot
  that does not exist, an object without `endobj`, bytes past a stream's `/Length` and object
  stream regions no row names. `/Length` is read as a top-level key with the lexer; one that
  cannot be read (over 20 digits, say), or that differs from where qpdf ends the stream,
  makes the whole body or the rest up to `endstream` stray.
- `supersededBytes`: old bodies of incremental updates (an older section's row for an object
  a newer section redefines, also when the newer section moves it into an object stream).
  Zero for a producer that writes one revision.
- `supersededSha`: the keyed hashes of those old bodies. When every sample has the same ones
  (a single signer), any other old body is a finding, even within the byte budget.
- `sections`: xref sections in the chain, one per revision.
- `trailerBytes`: the chain trailers and xref stream dictionaries, summed, read with the lexer.
- `freeEntries`: free xref rows over the whole chain. More than the samples had is a finding.
- `spellingBytes`: bytes spelled longer than they need, in the bodies the reader uses: a plus
  sign, leading zeros, trailing fraction zeros, `#xx` in a name for a regular character,
  octal escapes of printable characters, needless backslashes and line continuations in
  strings. Not counted inside streams. Slack: 4 bytes over the largest sample.
- `hexWhitespace`: whitespace inside hex strings. No slack: producers write none.
- `emptySubsectionBytes`: zero-count xref subsections. No slack: a reader never needs one.
- `wrapperWhitespace`: whitespace inside ASCII85 and ASCIIHex bodies that a regular line
  layout does not explain (lines of one width, one end of line between them). No slack. The
  line widths per stream kind are learned too (`wrapperWidths`); another width is a finding.
  Every PDF whitespace byte, NUL and form feed included, is skipped by the decoders.
- `generations`: the generation numbers of in-use rows. Another number is a finding.
- `freeRowsSha`: the keyed hash of the free rows (object number, next free object,
  generation). Pinned when every sample has the same free rows.
- `commentSha`: the keyed hash of the comment contents in file order. When every sample has
  the same comments, any other content is a finding, even at the same length. When samples
  differ, only `commentBytes` bounds them. It is not compared for a layout that matches no
  version.
- `whitespaceKinds`: the whitespace byte values the samples used. An unseen NUL or form feed,
  or any unseen value together with whitespace over the budget, gives `GAP_BYTES`. An unseen
  tab or CR alone, within the budget, gives `GAP_WHITESPACE_KIND` (a warning).

A chain that leads to no readable xref section gives `HARDENING_INCOMPLETE`. The `startxref`
value is read with any amount of whitespace. Xref rows may end in the 19-byte form (`n\n`) that
some writers use. A repeated `/Prev` key keeps its last value, as qpdf does, and the other
target is stray.

`dictKeys` lists the dictionary key names per object kind (at any depth inside the object,
dictionaries inside indirect arrays included, the trailer under `trailer`). A key the samples
never had in that kind is `OBJECT_BUDGET`, critical. For a layout that matches no version,
only the kinds the nearest version knows are checked, and the kinds it does not know may hold
at most 256 bytes together (count times the largest written size per kind): a new layout may
bring a small new dictionary, not a container for data under a made-up `/Type`.

`roles` budgets every object by its structural role: its kind and the keys every sample has
(`keys`); keys only some samples have are `optional`. Key sets of one kind that share most
keys form one role: one key set holding the other and at least half its size, or most keys
shared. A document's dictionary matches a role when it has every required key and no key
outside the required and optional ones. Objects that are not dictionaries (an indirect string, number or array)
have roles too (`value:string` and so on), and so do the trailer and the document
information dictionary. Per role:

- `bytes`: the largest size the role can have with its values inside their shapes (every
  variable value at its bound, every optional key present), plus 8 bytes or 2 percent,
  whichever is more;
- `values`: per value path, the shape the samples had. A name or string that is the same in
  at least 3 samples, and in every sample that has it, is pinned (keyed hash). A variable
  name may be as long as the longest sample. A variable string may be the longest sample
  plus 32 bytes or twice it, whichever is more, at most 256 bytes. Any text is allowed in
  it (printable ASCII, other PDFDocEncoding text, UTF-16BE with a byte order mark: the
  classes nest); control characters other than tab, line feed and carriage return, bytes
  PDFDocEncoding does not define and UTF-16 that does not decode only when the samples had
  them. A date (`D:` string) keeps its exact length, and its value lies from a year before the
  samples' earliest to the verify date (XMP dates and the signing time too). Numbers keep
  their integer digits (layout numbers such as `/Length` and `/Size` excepted). When every
  sample wrote the same number D of decimal places, a value has exactly D places (trailing
  zeros only to reach D, as `%.2f` writes `1.50`), or fewer without a trailing zero (as a
  producer that strips zeros writes `1.5`); more than D is critical. That costs at most one
  bit per number that ends in a zero. Otherwise it may have fewer places, no more than the
  samples', and a value ending in a zero only at a number of places where a sample had one (no slack). Arrays keep their length range;
- `pin`: when every sample has the role with the same objects, the keyed hash of their
  canonical form (keys sorted, references written as `R`, dates as their length).

Pins need at least 3 samples. With fewer, `learn` and `templates check` warn "fewer than 3
samples: value pins disabled" and the profile keeps shapes and length bounds only. Object
and xref stream dictionaries, the trailer, and objects that follow the glyphs of a subset
font (its `/Font`, `/FontDescriptor`, `/Widths`, font program and ToUnicode map) are never
pinned whole.

A role no sample had, a key no sample had, a size over the role budget or a value outside
its shape (another value for a pinned name, too) is `OBJECT_BUDGET`.

Harmless metadata keys are the exception (`METADATA_ALLOWLIST` in
`sealgate/hardening/facts.py`). In the document information dictionary: `/Title`, `/Author`,
`/Subject`, `/Keywords`, `/Trapped`; in the catalog: `/Lang`, `/PageLabels`, `/MarkInfo`,
`/ViewerPreferences`. One of these that no sample had is `UNSEEN_METADATA_KEY`, a warning
(quarantine, human review), when its value keeps to its rule; it then does not count against
the role, the key set, the object size or the file size. The rules, all on direct objects:

- `/Title`, `/Author`, `/Subject`, `/Keywords`: a text string (any text class, no binary),
  at most 256 bytes;
- `/Trapped`: `/True`, `/False` or `/Unknown`;
- `/Lang`: a language tag (letters, then `-` and letters or digits), at most 35 bytes;
- `/MarkInfo`: only `/Marked`, `/UserProperties` and `/Suspects`, each a boolean;
- `/ViewerPreferences`: only the keys PDF 32000 defines, each with its type and, for names,
  one of its values; `/NumCopies` a positive number of at most 4 digits; `/PrintPageRange`
  an even number of page numbers, at most 16;
- `/PageLabels`: a number tree with `/Nums` only, at most one label per page in page order,
  each label with only `/S` (`/D`, `/R`, `/r`, `/A`, `/a`), `/P` (text, at most 32 bytes)
  and `/St` (a positive number of at most 4 digits).

A value outside its rule, an indirect value, or any other unseen key stays critical. Keys that
can start actions or carry files (`/OpenAction`, `/AA`, `/Names`, `/AcroForm`, `/Metadata`,
`/OCProperties`, `/Outlines`, `/URI`, ...) are never on the list. The catalog keys of the list
are not part of the skeleton. `allowUnseenMetadataKeys: false` in a version's `hardening`
makes them critical again (an edit that needs a new approval). The trailer `/ID` value
is left out (see "What stays free"); its form is pinned (hex or literal, two entries, the
length of each), as is the header line (`GAP_BYTES`). Key names are read decoded (`/I#44` is
`/ID`). A `#xx` escape for a regular character counts as spelling, and more escapes than
the samples had (`gaps.nameEscapes`, no slack) is `GAP_BYTES`.

Font descriptors are found by structure, not by `/Type` (which is optional): every
dictionary a font names as `/FontDescriptor`, and every dictionary with `/FontName` and
`/Flags`. A font program that does not open is `FONT_ERROR`, wherever it is read.

`/Widths` of a simple TrueType font must follow the embedded program: the glyph's advance
times 1000 / unitsPerEm, within one unit of the last written digit; 0 only for a code the font
does not map (`FONT_TABLES`). The profile also learns how the producer writes that number
(`widthsRounding`: rounding mode and decimal places, trailing zeros or not, or a count of
significant digits). A width written another way, one more zero included, is `FONT_TABLES`. The `/W` array of a CIDFontType2 font is held to the same rule,
and every CID it lists must map a glyph, when every sample's `/W` follows the program
(`cidWidthsExact`; some producers write it from another copy of the font). Its array lengths
then follow the CIDs a document uses and are bound only by the role's byte budget. Glyph descriptions must fill their `loca` span, with at most 3
zero bytes of padding, and nothing may follow the last glyph but those 3 bytes. `hmtx` and
`loca` may not be longer than the glyph count needs. `fontStructure` binds what a font writer
computes: table checksums, the whole-font checksum in `head`, zero table padding, the order of
the table directory and of the table data, and the `head` dates, read from their bytes
(pinned when every sample has the same; when the samples share `created` and differ in
`modified`, the producer stamps on save: `created` is pinned and `modified` may be any time
from the samples' earliest to now; the same holds when every sample has the same dates and
`head` recompiles byte for byte, since such a producer may stamp and samples saved in one
second cannot show it; with fewer than 3 samples, in a sane range).

Every field of `head`, `hhea`, `maxp`, `OS/2` and the `post` header is pinned or derived
(`fonts.FAMILY.header`). The `OS/2` fields that follow the subset (first and last character,
average width, context, the Unicode and code page ranges) are recomputed; a range the
producer does not recompute stays within the samples' and the reference font's bits.
`numberOfHMetrics` may be the glyph count or the compacted count. `name` records must be
the reference font's or the samples', only a 6 letter subset prefix (the font's tag) on
name IDs 1, 4 and 6 apart. The table directory's search fields follow the table count, and
`cmap` language fields are 0 or the samples' values. A field that follows the glyphs (the font box, the `hhea` metrics,
the `maxp` maxima, `numberOfHMetrics`, `indexToLocFormat`, `head` flag bit 1) must equal
the value recomputed from the glyphs when every sample's does; otherwise it stays within the
samples' and the reference font's extremes. Every other field is pinned: to the samples'
values with 3 or more samples, else to the reference font's value or the samples' common one.

A producer whose sample tables all recompile byte for byte with fontTools (fontTools.subset)
leaves no byte outside a field: the profile keeps the tables that do in every sample
(`roundTrip`), and such a table that does not in a document is `FONT_TABLES`. `kern`,
`hdmx`, `vmtx`, `LTSH` and `VDMX` must always recompile byte for byte; with a reference font
their values for the glyphs present must be the reference's, without one their size may not
exceed the samples'. A table no sample had is `FONT_TABLES` (the table set). Tables of a known format are read to their end: `head`,
`hhea`, `maxp`, `OS/2` have their exact size, every `cmap` subtable has the length its
format and counts give (formats 0, 2, 4, 6, 8, 10, 12, 13, 14; another format is a finding),
the version is 0, and the table has no bytes no record reaches (in formats 2, 4 and 14 only
the glyph index ranges and variation tables a record points to count as used), `post` has its format's exact length (format 2:
one name index per glyph, the names above the standard ones numbered in order, one string
each, nothing after them), `name` holds only its records and strings. Unused bytes count
with those after `hmtx` and `loca` (no slack over the samples); a table that does not fit
its format is a finding. `glyf`, `loca` and `hmtx` have no byte bound of their own: their
bytes are the glyphs, each known by hash or bounded as a new glyph. Other tables that follow
the glyph set (`cmap`, `post`) may be 25 percent and 8 bytes larger than the samples'
largest, the rest 2 percent (at least 8 bytes). The layout tables (`GDEF`, `GPOS`, `GSUB`,
`MATH`, `BASE`, `JSTF`) of a font that is not a subset are pinned when at least 3 samples
agree. Otherwise (and always for a subset font) each may be the samples' largest times
1.5625 plus 8 bytes, never more than the reference font's table; their full size is free,
and `learn` and `templates check` warn (supply `--reference-font` to bound them by the
reference). GSUB closure glyphs count as drawn under a pinned GSUB, or with a reference font
when the reference's GSUB substitutes them in; without a reference they count as new
glyphs against the new characters' budget, and a document that shows no new character may
have none. The glyph count may be 25 percent over the largest sample.
Every glyph's hinting program, and `fpgm` and `prep`, must be a well-formed TrueType
instruction stream, a glyph program with no push dropped at once (`POP` or `CLEAR` right
after a push). A glyph's stored box is its points' box, or with a reference font the
reference glyph's stored box, or without one no further off than the samples' (`bboxDevMax`).
Glyphs with identical bodies may be no more than the samples had (shapes the reference font
itself has several times not counted). A `post` format 2 name must be a glyph name
(`[A-Za-z0-9._]`, 1 to 63 characters, not starting with a digit); a known glyph keeps a
name the samples or the reference gave it, and a glyph the samples and the reference did not name must have a canonical name: one the
Adobe Glyph List rules read as its own character (a glyph no cmap entry maps: as at most 4
characters), `glyphNNNNN`, or `.notdef` for glyph 0, never a dot suffix. Glyph ids
keep the producer's order (`glyphOrder`: by code, by first use in the text, or the
reference font's order, kept only when neither of the others held; one of the orders every
sample followed must hold, and a Type0
font mapped by `/Identity` is never in code order). Anything else is `FONT_TABLES`.

**Glyphs and the reference font.** Glyphs are compared by what they are, not by how their
bytes are packed: contour count, points, on-curve and overlap flags, contour ends, the
composite flags that change the result with offsets and transforms (component glyph
numbers, which a subsetter renumbers, are replaced by the resolved outline), the hinting
program, and the `hmtx` advance and left side bearing. The bytes of a known glyph must then
be the samples' or the reference's, or, for a producer whose sample glyphs are all packed as
fontTools packs them, fontTools' packing; a new glyph must be packed the producer's way
(`FONT_GLYPH`). A glyph without hinting
instructions also matches a glyph whose hash is the same with the instructions left out
(a subsetter that strips hinting keeps every other byte). The match is per character: a
glyph shown for a character must be the reference font's glyph for that character (by its
`cmap`), or, without a reference, the glyph the samples showed for it; a known glyph drawn
for another character (a '9' where the text says '0') is `FONT_GLYPH`. With a reference
font (`--reference-font`), a glyph that matches neither the samples nor the reference is
`FONT_GLYPH`, critical; a glyph that matches the reference has no further bounds. Without
one, a subset font shows a glyph no sample had whenever a document uses a character no
sample used: such a glyph is reported as `FONT_GLYPH_UNVERIFIED` (INFO, no signal) while it
stays within a budget learned from the samples' glyphs: no more new glyphs than new
characters, each with at most 1.25 times the points and no more contours or hinting bytes
than the samples' largest glyph, every point inside the font box, their hinting together at
most the samples' mean glyph program per new glyph (one of them up to the samples'
largest), and in all at most twice the samples'
largest glyph in bytes per new character. Over the budget it is a warning
(quarantine, human review). A new glyph for a character the samples showed with another
glyph, one that no code maps and no composite draws, or one that no shown text draws, stays
`FONT_GLYPH`. A glyph shown for several characters (a ligature) must be one the samples
showed for them or the glyph the reference font's `GSUB` makes from them (`FONT_GLYPH`).
Glyphs no shown text draws are allowed only when the samples had them (a subsetter that
keeps a fixed range) or the font's `GSUB` reaches them from the drawn glyphs (a ligature, an
alternate); with a reference font an undrawn glyph the samples never had is `FONT_GLYPH`.
A sample glyph stripped of its hinting counts as that glyph. How many undrawn glyphs a
program keeps is free within the glyph count; for a producer that keeps only the used
glyphs, any undrawn glyph but `.notdef` is `FONT_TABLES`.
The text a code stands for comes from the ToUnicode map, or for a simple font without one
from its encoding (`/WinAnsiEncoding`, `/MacRomanEncoding`, `/StandardEncoding`,
`/Differences`); codes reach glyphs through the `(3,1)` cmap by character, else the `(1,0)`
cmap by code, else the `(3,0)` symbol cmap at `0xF000` plus the code. The font is part of the
graphics state: `q` saves it and `Q` restores it. An unverified glyph can carry a forged
shape and covert data in its outline and program, so give a reference font for every subset
font: `learn` and `templates check` warn for each subset font without one.

ToUnicode entries for codes outside the map's codespace are `GLYPH_MAPPING` with no slack.
Entries that map no glyph of the font count, and more than the samples had is
`GLYPH_MAPPING`; their targets must be what the producer writes for an unused code
(`toUnicodeUnusedTargets`, for example `<0000>`). A map that does not parse is a finding
too. The text around the map (`/CMapName`, `/Registry`, `/Ordering`, every block other than
`codespacerange`, `bfchar` and `bfrange`, and the other PostScript) is pinned when every sample has the same, otherwise bound to the longest sample
plus 8 bytes (`cmapMeta`, `RESOURCE_UNKNOWN`). A block type no sample had (`notdefchar`,
`cidrange`, ...) is `RESOURCE_UNKNOWN` too.

Type 1 and CFF programs (`/FontFile`, `/FontFile3`) are pinned by hash when every sample has
the same one; otherwise their size may be the largest sample plus 2 percent (at least 64
bytes). Their tables are not read (see "What stays free").

The page content is bound too: its whitespace beyond one byte per separator and its comments
may be 16 bytes more than the samples had (`CONTENT_SIZE`). Field text itself does not count
there: a longer value is not filler. The keyed hash of its comments is pinned when every
sample has the same (`GAP_BYTES`). Every operator (page content and forms) must have the
operand count and types its definition gives (`TJ`: strings and numbers, at most one number
per string byte plus one); more misfits than the samples had (none for a conforming
producer, none at all without a profile) is `CONTENT_OPS`, critical. The operands of
instructions that show field text may
have one more integer digit than the samples had per operator, and no more decimal places
(`CONTENT_OPERANDS`). Every other instruction, inside field text blocks too, keeps per
position its operand kinds, the names the samples used there (where they used several
resource names: a resource of that category, no longer) and the digits of its numbers (one
more integer digit), `CONTENT_OPS`, critical; a number every sample had with one value that
changes within its digits is `CONTENT_OPERANDS`. A number is pinned only when at least 3
samples have the position and all agree; on a positioning operator (`Td`, `TD`, `Tm`, `cm`,
`re`, `m`, `l`, `c`, `v`, `y`) a number with a fractional part may change by one unit of its
last fractional digit, at most 32 such numbers per document (more is `CONTENT_OPERANDS`);
integers, matrix coefficients such as `1 0 0 1` included, keep their value.
Forms get the same per sequence (values pinned only for a sequence every sample has), and
for a sequence no sample had, per operator. A field text instruction may be three times the longest sample plus 64
bytes, or three bytes per point of the field box width when that is more, so a value that
fits its box passes. `BOILERPLATE_MISMATCH` and `CONTENT_OPERANDS` stay warnings by design:
a legitimate text change produces them too, and the document is quarantined for review.
The same holds for a visible change to boilerplate graphics (a line width, a colour): a
visible content forgery goes to human review, covert data is critical.

Form XObjects that vary (a stamp, a code) get the checks of page content. When every sample
has the same set of form sequences (and there are at least 3 samples) they are pinned.
Otherwise the profile keeps the operators seen and their counts: a count every sample agrees
on stays exact, drawing operators and counts that vary may be 25 percent over the largest. An
unseen operator, operand digits beyond the samples' per operator (one more integer digit, no
more decimal places or trailing zeros, numbers inside arrays such as `TJ` kerning included),
string bytes in one instruction beyond the field text bound, comments (pinned when constant,
otherwise no more bytes than the samples had), whitespace and comments beyond the samples
plus 8 bytes, and separators off the learned pattern are `RESOURCE_UNKNOWN`. A variable
form's size may be the largest sample plus 64 bytes.

Instructions that vary outside field text may be 64 bytes over the largest sample
(`CONTENT_OPS`, critical); text showing instructions (`Tj`, `TJ`, `'`, `"`) outside the
template's field areas over that size, and field text over its bound, are `CONTENT_OPERANDS`
(a warning: visible text). Property lists
of `BDC` and `DP` inside field text keep the samples' shapes (keys and value types), and
their strings the variable string bound (`CONTENT_OPS`).

Inline images (`BI ... ID ... EI`) get the image treatment (`inlineImages`): the dictionary as
written (abbreviations and the whitespace delimiter before `EI` included) must be one the
samples wrote, as must the filters and the geometry (`OBJECT_BUDGET`); the data is decoded layer by layer with
nothing left over (every filter has an exact end: ASCII85 `~>`, ASCIIHex `>`, the end of
the zlib data, RunLength 128, LZW 257 with zero bits to the byte, a JPEG marker walk to EOI;
nothing after it; CCITTFax has no end rule and is refused) to exactly the size its geometry
gives, at the producer's zlib level and wrapper layout (`FLATE_TRAILING`, `FLATE_PADDING`),
with no more encoded bytes than the largest sample plus the size slack. An inline image where no sample had one, or more
than the samples had, is `RESOURCE_COUNT`. The data between `ID` and `EI` is not read for
comments or separators.

`separators` records how the producer separates tokens, in the file body and in page
content: per context (the kind of token before and after) the whitespace it writes there and
the columns where it writes it. A separator spelled another way counts its bytes, a line
wrapped far from the learned columns counts one; more than 8 in a document is `GAP_BYTES`.
A rewrite by another tool fails here even when no value changed.

`flateLevels` lists, per stream kind (object streams included), the zlib level at which every
sample stream recompresses to its exact bytes. A variable stream of that kind that no learned
level reproduces was re-encoded (sync flushes, another level) and is `FLATE_PADDING`. A zlib
upgrade on the producer's side that changes its output needs a refresh. ASCII85 and ASCIIHex
layers keep the producer's line width and line end.

`variableDecodedMaxBytes` bounds the decoded size of variable streams that are not images, per
kind. `cmapSyntax` bounds comments and extra whitespace inside variable CMaps (`GAP_BYTES`).
`expansion` bounds decoded against raw size over the streams that are not images: the total
ratio, and the decoded bytes of the streams over 20 times their raw size, summed (many small
padded streams add up there).

A layout that matches no version keeps the tight checks of everything the nearest version
has: every role found there (values, pins, sizes), every font of the same family, the page
content's extra bytes and comments, the header and the separators. Only roles the nearest
version lacks share the 256 byte budget, and the resource counts and the instruction template
are left out. Deviations are critical.

For a document without a matching profile (`check_layout_free`, and a layout that matches no
version) absolute ceilings apply instead: the streams that are not images and decode to more
than 50 times their raw size may decode to less than 64 KiB together, those streams to at most
64 MiB together, and the images to at most 256 MiB. Real files stay below 15 times and 7 MiB. A
layout that matches no version may also have at most twice the nearest version's stream count
plus 32 (`RESOURCE_COUNT`).

An image is decoded with its geometry as the cap (width, height, components, bits per
component, one predictor byte per row, plus 1 KiB); more is `OBJECT_BUDGET`. JPEG, JPEG 2000,
JBIG2 and CCITT data is not decoded: it may be at most twice the raw pixel size plus 64 KiB,
and JPEG 2000 data must start with its signature. An image of any filter needs a sane size:
sides from 1 to 65536 pixels and at most 2^27 pixels in all; otherwise nothing bounds its data
and it is `OBJECT_BUDGET` without being decoded. A stream that is
not an image and uses one of those codecs counts as over the cap. Filter names are read in full
(`/Fl` is `/FlateDecode`, and so on). Decoded sizes are measured layer by layer in chunks
(Flate, ASCII85, ASCIIHex, RunLength, LZW). A layer that fails to decode counts as over the cap,
and qpdf decodes a stream only after it was measured. ASCII85 data ends only at `~>`. LZW is
slow in pure Python, so a document may decode at most 4 MiB of LZW in all, each code counting at
least one byte (a clear code too); more is over the cap.

### What stays free

Some room is accepted and not counted (`docs/design.md` has the capacity per file):

- the 32 bytes of the trailer `/ID` values (the form is pinned);
- the 8 separator bytes off the producer's pattern (`separators`);
- the slack of each gap budget (16 bytes for `commentBytes` and `strayBytes`, 4 for
  `spellingBytes`, 16 for `whitespaceBytes` and for page content whitespace);
- a signer certificate up to 64 bytes larger than the samples', and the CMS container up to
  2 percent (at least 64 bytes) larger; without `pinSignerCerts` the certificate bytes
  themselves (a certificate the signature validator accepts);
- inside a Type 1 or CFF program that varies: its 2 percent size slack;
- inside a role budget, variable strings up to their bound (see `values`); readers show the
  information strings as document properties;
- per variable form, 8 bytes of whitespace and comments over the samples;
- the glyphs reported as `FONT_GLYPH_UNVERIFIED` (no reference font), within their budget;
- font tables that follow the glyph set (`cmap`, `post`): their values, within 25 percent
  and 8 bytes over the samples' largest; the layout tables of a subset font within the
  samples' largest grown by 25 percent squared and 8 bytes, never above the reference's;
- for a producer that stamps fonts on save (samples that differ in it, or a `head` that
  recompiles byte for byte), the `head` modified time (from the samples' earliest to now);
- allowlisted metadata keys no sample had (`UNSEEN_METADATA_KEY`, a warning): visible text,
  within their rules;
- trailer dictionaries of older revisions beyond what `trailerBytes` counts;
- similarity steering inside one template (the TLSH distance of a document to its own layout).

NUL bytes after the last `%%EOF` are trailing data even when a producer writes them: such a
producer gets `TRAILING_DATA` (fail closed).

The gap scan gets half of the worker CPU time left when it starts (`engine.sandbox.cpu_s`,
about 5 of the default 10 seconds; roughly 25 MB of PDF syntax on a current machine), never
less than zero. A document that needs longer gets `HARDENING_INCOMPLETE`, which is critical.

### Profile version

`hardening.profileVersion` is the format version of the profile. `learn` writes it, and the
approval digest covers it. `hardening.learnedWith` records the sealgate version that learned the
profile; nothing reads it for a decision. A profile without `profileVersion` is version 1.

Each sealgate release has two numbers (`PROFILE_VERSION_MIN` and `PROFILE_VERSION_CURRENT` in
`sealgate/hardening/profile.py`):

- `PROFILE_VERSION_CURRENT` is the version `learn` writes now.
- `PROFILE_VERSION_MIN` is the oldest version the checks accept. Older profiles measure
  something else, so they are refused with `HARDENING_ERROR`, detail "profile version N, this
  sealgate needs M or newer: learn again".
- A profile newer than `PROFILE_VERSION_CURRENT` comes from a newer sealgate. It is refused
  the same way, detail "profile version N is newer than this sealgate supports: upgrade
  sealgate".

A refused profile does not switch the document checks off: the checks that need no profile
(bytes after compressed data, a stream over the decode cap, image sizes, the signature
container shape) still run. The document is quarantined either way. A profile of an accepted
version that lacks one of its required keys is broken (edited, or written by a faulty tool):
it gives `HARDENING_INCOMPLETE`, critical, detail "profile lacks KEY,...", together with the
checks that need no profile.

`sealgate templates check DIR` lists every template version with its profile version and what
it needs (`ok`, `learn again`, `upgrade sealgate`, or `none` without a profile). It exits 1 when
any version needs action or a template does not load. `GET /v1/templates` shows the same per
version.

To learn again, run `sealgate learn --id ID DIR` on genuine samples of the layout. For a
layout whose approved version needs `learn again`, learn adds a refresh candidate
(`cand-XXXXXXXX-refresh`) with `supersedes` set to the old version id. `--refresh` (or
`refresh=true` on `POST /v1/templates/{id}/learn`) does the same for every layout found,
whatever its profile version. Approve the candidate as usual, under the old id or a new one:
the approval replaces the old version. A refresh must keep the skeleton of the version it
replaces and may not drop its hardening profile. Its profile must be of the current version,
have every required key and be learned with the same key as the profile it replaces.

Before approval, `sealgate approve` and `GET /v1/templates/{id}/versions/{cand}` show what the
refresh changes: the version it removes, the profile keys added, removed or changed, and a
numeric diff of every budget (`loosening`, with `loosens`, `minorLoosens` and `tightens`
counts). A budget loosens when a number grows (the low end of a range when it falls), a list
of allowed values gains entries, a pin is dropped, a key is removed, a stream is added to or
removed from `fixed`, or the version's `boilerplateSha256` or `tlshReference` changes. A
number that grows by at most 2 percent and at most 64 is listed as minor. Keys that only one
of two profile versions has are listed, not counted. A refresh that loosens anything but
minor numbers needs `--accept-loosening` (`acceptLoosening: true` on the server); without it nothing is approved,
so a refresh from samples that carry extra data cannot widen the budgets unseen. The approved
version records the replaced one under `superseded` (its id and approval digest). Until then the
old version stays in place and its documents keep getting `HARDENING_ERROR`.

This release writes version 11 and needs version 11. Version 6 left the header version out of
the skeleton (`skeleton-v2`), so a version 5 profile's layout gets a new candidate, not a
refresh: approve it as a new version and remove the old one. A version 6 profile is learned
again as a refresh. Version 7 widens the variable string bounds and the field text budget,
so expect that refresh to need `--accept-loosening`; check the listed changes first.
Version 8 adds operand arity, the full glyph record and per character glyph match, program
and `cmap` size checks, the unverified glyph budget and undrawn glyphs, and lets variable
strings take any text class and numbers fewer decimal places. A version 7 profile is
learned again as a refresh. Version 9 adds inline images, every `head`, `hhea`, `maxp` and
`post` header field, the tables that recompile byte for byte, `cmap` reachability, glyph
names, per glyph tables, glyph order, undrawn and ligature glyphs, glyph identity apart from
its packing and stored box, simple font encodings, exact decimal places for fixed formats,
and harmless metadata keys. It also drops the allowlisted catalog keys from the skeleton, so
a version 8 template of a layout that has one gets a new candidate, not a refresh. A version 8
profile is learned again as a refresh. Version 10 adds the instruction operands of field
blocks and forms, `OS/2` and `name`, canonical glyph names, the exact end of every inline
filter, the derived new glyph budget, layout table pins, dates against the verify date,
ToUnicode entry codes and counts, FontDescriptor values, xref stream predictors and signed
attribute values. A version 9 profile is learned again as a refresh. Version 11 adds JPEG
marker segments, calendar dates, the reference's GSUB closure and layout table sizes,
signer certificate pins (`pinSignerCerts`), and leaves subset layout tables, `OS/2` and
`name` unpinned as whole tables. A version 10 profile is learned again as a refresh.

## Known limitations

- Induced rects assume single-line values. A value that wraps onto a second line is not
  supported: the second line falls outside the rect or is read as boilerplate.
- A field whose text is the same in every learning sample is treated as boilerplate, not as
  a field. Learn from enough varied samples. Three is the minimum and more is better.
- Fonts pinned by hash in a learned profile make any font re-serialisation a finding, even
  when glyphs are identical. A producer that re-saves fonts needs a new version.
- The producer's zlib output, separators and number formatting are learned. A library
  upgrade on the producer's side that changes them needs a refresh.
- A key that no learning sample has is a finding, also when the producer writes it only
  sometimes. Learn from samples that cover the optional keys.
- A layout whose page count or page structure varies is learned as one role set per page
  structure seen. A document with more pages than any sample differs in roles and sizes.
  Learn each page count as its own version.
- Inline rules passed to `Engine.verify(templates=...)` go through the same validation as
  stored ones, including digest checks. The verdict reports `rulesSource: "inline"` so a
  consumer can see which rules ran.
- A rect applies to every page, and one value is read per rect.

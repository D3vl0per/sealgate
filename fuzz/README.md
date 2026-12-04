# Local fuzzing and adversarial simulation

This directory is a local development tool. It never runs in CI, it is outside `testpaths`, and
its dependencies live in the opt-in `fuzz` dependency group (not in `default-groups`, not in any
package). `uv sync`, `make test` and builds do not install or need them.

Findings reach `make test` only by hand: confirm a finding through the real sandbox, then write a
deterministic test in `packages/sealgate/tests/` (and, when an attacker can produce the case, a
named mutation in `sealgate/tools/mutate.py`).

All inputs are synthetic (`sealgate.tools.fixtures`). Output goes to `.fuzz_out/` (ignored by
git). Summaries and finding records hold sizes, kinds, codes and offsets, never document values.

## Setup

```
uv sync --group fuzz        # or prefix every command with: uv run --group fuzz
```

atheris ships wheels for x86_64 Linux only. Elsewhere the `fuzz_*.py` harnesses fall back to a
pure-Python driver that feeds the same targets (set `FUZZ_PURE=1` to force it).

## Pieces

| File | What it does |
| --- | --- |
| `seeds.py` | Builds six synthetic corpora and learns and approves one template per corpus: `v1-unsigned`, `v2-objstm-xref`, `v1-var-subset`, `v1-signed-cms`, `v1-signed-nested-kids`, `v1-rich-media`, `v1-unhardened` (learned without hardening). Cached per sealgate source digest, so a patched tree learns fresh profiles. |
| `mutators.py` | Structure-aware mutators M1 (streams and containers), M2 (syntax gaps, post-EOF tails), M3 (shadow updates, CMS slot), M4 (content, field marks), M5 (volatile keys), M6 (benign skeleton change around a tamper), M7 (hidden syntax: hex string whitespace, shadow bodies of object stream members, extra object stream members, empty xref subsections, separator swaps, hostile AcroForm types, fake trailer/xref/startxref sections, text-encoded container bombs, decoy /Length entries, shadow placements, /Length digit runs, chained fake /Prev sections, strings in the /XRef dictionary, other spellings of the same value and unknown keys). M3 also adds a valid signature as a nested widget kid, with or without its own /T, to unsigned seeds. Byte surgery rewrites xref tables, xref streams, startxref and /Prev so qpdf reads the result without warnings. |
| `oracles.py` | In-process runner (the real pipeline with the worker code called in process) and the oracles: bypass, signal downgrade, pypdfium2 observatory (pixels, text, decoded size on PASS), zero value leak, fail closed, plus a signature visibility check (a signature the mutator added must be counted by the hardening facts). The learning oracle lives in `seeds.py`. |
| `simulate.py` | Timed multi-process campaign. Shrinks each violation and saves one reproducer per class under `.fuzz_out/findings/<id>/`. `--calibrate` prints the time to the first rediscovery of each known gap class. |
| `confirm_sandbox.py` | Re-runs findings through `Engine.verify()` with the default sandbox limits and through `sealgate verify`, checks the exit code, the time budget and that no worker process is left. |
| `test_fuzz_properties.py` | Hypothesis properties per mutator family (run by hand). |
| `fuzz_rawscan_diff.py` | atheris: raw scan, syntax bytes, duplicate objects, gap accounting (`hardening/gaps.py`, skipped when the tree has no such module); decoy stream spans; comment undercount; slow inputs. |
| `fuzz_intake_revisions.py` | atheris: intake, end-of-file markers, duplicate and orphan objects. |
| `fuzz_hardening_helpers.py` | atheris: Flate, JPEG, DER, CMS and field mark helpers. |
| `fuzz_hybrid_pipeline.py` | atheris: the input picks a seed and up to four mutators; oracles 1 to 4. |

## Commands

```
# seeds only (also built on demand by every other command)
uv run --group fuzz python fuzz/seeds.py

# quick targeted simulation
uv run --group fuzz pytest fuzz/test_fuzz_properties.py --hypothesis-seed=20261202

# timed campaign with calibration table (time is per job)
uv run --group fuzz python fuzz/simulate.py --out .fuzz_out --time 180 --jobs 16 --observatory --calibrate

# coverage-guided harnesses (60 s each)
mkdir -p .fuzz_out/corpus_rawscan
uv run --group fuzz python fuzz/fuzz_rawscan_diff.py .fuzz_out/corpus_rawscan \
  -artifact_prefix=.fuzz_out/ -max_total_time=60 -rss_limit_mb=4096
uv run --group fuzz python fuzz/fuzz_intake_revisions.py .fuzz_out/corpus_intake -max_total_time=60
uv run --group fuzz python fuzz/fuzz_hardening_helpers.py .fuzz_out/corpus_helpers -max_total_time=60
uv run --group fuzz python fuzz/fuzz_hybrid_pipeline.py .fuzz_out/corpus_hybrid -max_total_time=60 -rss_limit_mb=4096

# confirm findings through the real sandbox and CLI
uv run --group fuzz python fuzz/confirm_sandbox.py .fuzz_out/findings/
```

## Reading results

- `P0 bypass`: a mutation tagged as an attack returned PASS.
- `P1 downgrade`: a tamper signal that must be handled as `malware_analysis` came out lower.
- `leak`: a field value, a fixed text line or the mutation sentinel appears in the verdict or inventory.
- `crash` and `slow`: an exception escaped, or a run took longer than the budget.
- The `gap` list names a known class when the violation matches one (F1 to F6 from the first
  audit, R1 to R23 from the reviews of the fixes, C1 for an equal-length rewrite of a comment the genuine file already has).

Expected tolerances are encoded in the mutators rather than reported: intake accepts up to 32
whitespace bytes or up to 2 other bytes (no NUL) after the last end marker; a few empty Flate blocks
or a content comment under about 64 bytes stay inside the learned slack, and a short `/Title`
is legitimate variation.

Known limitation found while building the seeds: a variable JPEG image is always reported as
`IMAGE_PROFILE`, because image profiles compare `decodedBytes`, which is not recorded for DCT
images. The rich-media corpus therefore uses one fixed JPEG.

Composition rules the mutators apply (so that a stacked mutation does not claim an attack that a
later step erased): a later edit of a stream of the same kind, a whole-file pikepdf save, or any
edit after a change to an object stream or xref stream clears the earlier expectation.

Rewrite control: a benign pikepdf or qpdf rewrite of a genuine file is blocked on purpose
(GAP_BYTES for separator spelling and, without care, for comment contents). The pikepdf-saving
mutators write the original comments back (`mutators.resave`) and are tagged `rewritten`; the
oracles judge such a mutant relative to the control (the same genuine file rewritten the same
way): finding parts the control also gets (numbers masked) do not count, so the mutant is
blocked only by what the control lacks. For any other mutation, a block whose only finding is
the comment pin is judged as the PASS it would otherwise be (C1 excepted). A key never seen in
training is critical by design and is not counted as a false positive.

R12 variants: `duplicate_index_row` (a second `/Index` row for an object stream member),
`classic_prev_section` (an older classic section reached by `/Prev` maps an object stream member
to a top-level body; with or without its own startxref and end marker) and `superseded_body`.

Covert-capacity classes (R17 to R23) must end as QUARANTINE with a critical signal; any other
block is reported by the `weak_block` oracle:

- R17 `m7_value_growth`: a longer font `/Name`, an `/Info` string rewritten at the same length or
  a little longer, extra decimal digits in `/Widths`, `/FontBBox`, `/MediaBox` and similar
  arrays, an unseen name value such as `/Trapped /False<junk>`. Top-level objects and object
  stream members.
- R18 `m7_ascii_whitespace`: spaces, newlines, CR and tabs inside an ASCII85 body, or a content
  stream wrapped in ASCIIHex with whitespace inside.
- R19 `m7_variable_font`: bytes after one glyph's data inside its `loca` span (glyf, loca and
  the table directory rewritten), extra or rewritten unused `bfchar` entries in the ToUnicode CMap.
- R20 `m7_generation`: an object with a generation other than 0 in its header, xref row and
  references (object stream members included), or data in the free-list head row; classic xref
  tables (signed files too) and xref streams.
- R21 `m7_new_glyph`: a new glyph for a new character on a variable-font layout (an unused
  code mapped in the ToUnicode map to a new code point and in the font cmap to a new glyph whose
  instructions or outline carry a payload; glyf, loca, hmtx, hhea, maxp and cmap rewritten in
  place with the table checksums). The payload sits in the hinting program (pushed values
  consumed by SCVTCI), in the outline (one byte or ten bits per coordinate) or in both. A text
  string draws the new code (appended, or in place of its last code) or none does. The
  `v1-var-noref` corpus is learned without a reference font: there a shown new glyph is
  FONT_GLYPH_UNVERIFIED (INFO) and may PASS up to the budget in `docs/design.md` (300 bytes per
  new character plus 384 bytes once); over it the verdict must not be PASS, and a warning for
  human review is enough. An undrawn new glyph, or any new glyph on a layout with a reference
  font, must be critical. When the drawn code lands in an expected field, the mutant is judged
  with the caller expecting the new character.
- R22 `m7_inline_image`: an inline image (`BI ... ID <data> EI`, gray, 8 bits) in page content
  or a form, drawn small or scaled to nothing; its samples are the payload.
- R23 `m7_metadata_key`: a key added to the document information dictionary (only while it
  lacks one of the allowlisted keys) or the catalog, top level or in an object stream. An
  allowlisted key with a value inside its rule (`/Lang`, `/MarkInfo`, `/ViewerPreferences`,
  `/PageLabels`, `/Keywords` and so on) is UNSEEN_METADATA_KEY: any block will do, a warning
  included. Over-bound, binary or indirect values and keys off the allowlist (`/OpenAction`,
  `/AA`, `/URI`, `/PageLayout`, `/PageMode`) must be critical.

Rewritten streams are deflated again at the zlib level of the original body (`recompress`),
because profiles pin the level per kind; level 9 everywhere would raise FLATE_PADDING and hide
the detector a mutation is meant to reach.

## False-positive oracle

`fp_oracle.py` renders fresh genuine documents per corpus and counts those that do not PASS:

```sh
uv run --group fuzz python fuzz/fp_oracle.py --n 20 --save
uv run --group fuzz python fuzz/fp_oracle.py --n 20 --train 2   # templates learned from 2 samples
uv run --group fuzz python fuzz/fp_oracle.py --n 20 --producers   # also the test suite's producers
```

Tiers: `in` (the seed generator with another random stream, oldest and newest dates), `length`
(names of 3 to 28 ASCII letters) and `glyphs` (names with letters outside ASCII). Only codes and
counts are printed; `--save` keeps the documents under `.fuzz_out/fp/`.

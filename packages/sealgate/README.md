# sealgate

Checks whether a PDF is a faithful instance of a learned document layout. It returns
findings and an attack signal. It does not store, delete or forward documents.

## Install

```
pip install sealgate
```

Python 3.12 or newer. The HTTP service is the separate `sealgate-server` package.

## Use

```python
from pathlib import Path

from sealgate import Engine, Settings
from sealgate.templates import TemplateStore
from sealgate.matchers import load_library

settings = Settings(profile_key_path=Path("profile.key"))
store = TemplateStore(Path("templates"), load_library())
engine = Engine(store, settings)

verdict = engine.verify(
    Path("document.pdf").read_bytes(),
    expected={
        "requestId": "req-123",
        "fields": {"report_no": "IR4K7Q2M9X1B", "site_code": "TEST BAY 07", "inspector": "ROWAN EXAMPLE"},
    },
)
print(verdict["status"], verdict["signal"]["level"])
for f in verdict["findings"]:
    print(f["code"], f["severity"], f["detail"])
```

For one document, `sealgate.verify(data, "templates")` builds the engine for you.
Verdicts never hold field values or document text.

## Command line

```
sealgate verify FILE        exit 0 PASS, 10 QUARANTINE, 20 REJECT, 2 error
sealgate induce DIR         draft a template from sample PDFs
sealgate learn DIR          add pending versions from sample PDFs
sealgate approve            approve a pending version
sealgate mutate FILE        write attack variants of a genuine PDF
sealgate eval DIR           run a labelled directory and report detection
sealgate signals [FILE]     assess a stream of verdicts for an attack
sealgate skeleton FILE      print the structural fingerprint
sealgate keygen PATH        write a new profile key
```

## Documentation

See the [docs](https://github.com/D3vl0per/sealgate/tree/main/docs) directory of the
repository: `developer-guide.md`, `template-format.md`, `verdict.md`, `findings.md` and the
design choices in `design.md`.

## License

Mozilla Public License 2.0 with the Commons Clause. See `LICENSE`. Source:
https://github.com/D3vl0per/sealgate

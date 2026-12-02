# sealgate-server

HTTP service for [sealgate](https://pypi.org/project/sealgate/). It takes a PDF, checks it
against the approved templates or against rules sent with the request, and returns the
verdict. It also serves a small web UI for building templates from samples and testing files.

## Install

```
pip install sealgate-server
```

Python 3.12 or newer. It installs `sealgate` of the same version.

## Run

```
sealgate-server gen-token --id ci --scopes verify   # prints a token and its tokens-file line
sealgate-server serve --config config.yaml
```

Every setting (listener, TLS, limits, tokens, templates, metrics, tracing, signed responses)
comes from `config.yaml`. An annotated example is `examples/config.yaml` in the repository.

## Documentation

The API, configuration and operations guides are in the
[docs](https://github.com/D3vl0per/sealgate/tree/main/docs) directory of the repository:
`api.md` and `operations.md`. A container image is published as `ghcr.io/d3vl0per/sealgate`.

## License

Mozilla Public License 2.0 with the Commons Clause. See `LICENSE`. Source:
https://github.com/D3vl0per/sealgate

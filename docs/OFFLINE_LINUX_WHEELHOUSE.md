# Reproduce the Linux verification environment offline

The supplied `requirements-linux-cp311-x86_64.lock` records one chosen filename, exact version and archive SHA-256 for each of 60 wheels. It targets CPython 3.11 on glibc x86-64 Linux with compatible manylinux tags. It covers the 49 main pins applicable to this platform and the 11 additional packages in the tokenizer dependency tree. Use a separate native lock for Windows, macOS, a different Python or a different architecture. The clean CI virtual environment obtains its installer from the Python interpreter bootstrap.

**Reviewed lock SHA-256**

`9d1bbc70a458c7c5f8ea249ef443dd212914cd0d7ffdb4bf96e6f0c536ec1847`

## Acquire on a compatible connected machine

Use CPython 3.11 with pip that supports JSON installation reports and dry runs (pip 23.1 or later). Start with an empty wheel directory. Keep the wheel directory and the reviewed lock separate. Only the acquisition step contacts the configured package index. The fetched artifact bytes must match their allowed hashes.

```bash
python3.11 -m venv .wheel-verify
venv_python="$PWD/.wheel-verify/bin/python"
lock="$PWD/requirements-linux-cp311-x86_64.lock"
wheels="$PWD/wheelhouse-linux-cp311"
mkdir "$wheels"
"$venv_python" -m pip download --only-binary=:all: --require-hashes \
  -r "$lock" --dest "$wheels"
```

## Verify and install on the offline target

Transfer the reviewed checkout and wheel directory. Obtain the expected digest from the trusted release record. On the target, create a fresh private virtual environment and set the two paths again if necessary.

```bash
expected=9d1bbc70a458c7c5f8ea249ef443dd212914cd0d7ffdb4bf96e6f0c536ec1847
"$venv_python" tools/wheelhouse_lock.py verify \
  --wheelhouse "$wheels" --lock "$lock" --expected-sha256 "$expected" \
  -r requirements.lock requirements-transitive.lock requirements-tokenizer.lock
"$venv_python" -m pip install --force-reinstall --no-index --find-links "$wheels" --only-binary=:all: \
  --require-hashes -r "$lock"
"$venv_python" -m pip install --no-index --no-build-isolation --no-deps -e .
"$venv_python" -m pip check
```

The verifier checks the previously reviewed lock digest before using pip's native resolver. It compares the resolver's full compatible set, exact filenames, downloaded-archive hashes and native platform with the lock. Missing dependencies, extra wheels, a changed wheel, an incompatible platform or an unapproved lock fail verification. It rejects URLs in root pins and dependency metadata before the offline resolver starts. The checked-in CI job executes these steps in its own virtual environment. A full successful Linux execution still needs a native runner with access to all 60 wheels.

## Updating or moving to a new platform

On a connected machine of the intended platform, populate a clean wheelhouse using `python -m pip download --only-binary=:all: -r requirements-transitive.lock -r requirements-tokenizer.lock --dest <new-wheelhouse>`. Resolve and create a candidate with `python tools/wheelhouse_lock.py create --wheelhouse <new-wheelhouse> --lock <new-candidate.lock> -r requirements.lock requirements-transitive.lock requirements-tokenizer.lock`. Review any dependency or version change; verify every filename and SHA-256 against the provider's release files or your internally approved mirror. Preserve the resulting digest in a reviewed release record before verification. The creation command requires a new output path. Locks hashed from bytes obtained in the same run still need a trusted comparison.

## Evidence and scope

The release metadata below provides a published archive digest for every selected wheel. The working host checked the wheel tags against the Linux target and the applicable direct/transitive project pins. Its local pip cache furnished 34 byte-identical universal wheels. The Windows smoke test installed an independently hash-checked subset into a fresh virtual environment with network indexes disabled. Package hashes identify the released bytes. They do not determine a package's advisory status.

- **Native Linux lock** — all 60 published digests and compatible filenames were found. The locked Linux wheelhouse was not available in full on this Windows host.
- **Windows smoke** — a fresh Windows CPython 3.11 environment installed the largest dependency-complete subset of the cached files, 28 wheels, with `--no-index --require-hashes`. All 28 archives matched the reviewed upstream digests, all 28 top-level installed distributions matched the expected versions, and `pip check` reported no broken requirements. Isolated imports succeeded for httpx, packaging, setuptools, six and Starlette. The 28-wheel Windows lock digest was `30e5c5fa5942e1db1ac6b1e9388f8779aea7f88418aa5f8dff70c478cce48f0e`. An earlier two-wheel smoke test also passed. The separate unit suite also installed generated fixture wheels with a transitive dependency and detected a changed wheel, missing dependencies, extra wheels and a substituted lock digest.
- **Implementation scope** — the hash lock covers Python verification dependencies. Interpreter bootstrap, OS libraries, the base container image, Terraform providers and model weights have their own identities.

## Digest provenance

Match the filename in the lock to the SHA-256 field for that wheel on the linked release. The coverage hash was also cross-checked in a [Debian source-package lock](https://sources.debian.org/src/python-mcp/2.3.0-2/uv.lock).

| Pinned release | Publisher record |
|---|---|
| annotated-doc 0.0.4 | [PyPI release files](https://pypi.org/project/annotated-doc/0.0.4/#files) |
| annotated-types 0.7.0 | [PyPI release files](https://pypi.org/project/annotated-types/0.7.0/#files) |
| anyio 4.12.0 | [PyPI release files](https://pypi.org/project/anyio/4.12.0/#files) |
| attrs 25.4.0 | [PyPI release files](https://pypi.org/project/attrs/25.4.0/#files) |
| certifi 2025.11.12 | [PyPI release files](https://pypi.org/project/certifi/2025.11.12/#files) |
| charset-normalizer 3.4.4 | [PyPI release files](https://pypi.org/project/charset-normalizer/3.4.4/#files) |
| click 8.1.8 | [PyPI release files](https://pypi.org/project/click/8.1.8/#files) |
| coverage 7.13.0 | [PyPI release JSON](https://pypi.org/pypi/coverage/7.13.0/json) |
| fastapi 0.127.0 | [PyPI release files](https://pypi.org/project/fastapi/0.127.0/#files) |
| filelock 3.20.1 | [PyPI release files](https://pypi.org/project/filelock/3.20.1/#files) |
| fsspec 2025.12.0 | [PyPI release files](https://pypi.org/project/fsspec/2025.12.0/#files) |
| h11 0.16.0 | [PyPI release files](https://pypi.org/project/h11/0.16.0/#files) |
| hf-xet 1.5.0 | [PyPI release files](https://pypi.org/project/hf-xet/1.5.0/#files) |
| httpcore 1.0.9 | [PyPI release files](https://pypi.org/project/httpcore/1.0.9/#files) |
| httpx 0.28.1 | [PyPI release files](https://pypi.org/project/httpx/0.28.1/#files) |
| huggingface-hub 1.15.0 | [PyPI release files](https://pypi.org/project/huggingface-hub/1.15.0/#files) |
| idna 3.11 | [PyPI release files](https://pypi.org/project/idna/3.11/#files) |
| iniconfig 2.3.0 | [PyPI release files](https://pypi.org/project/iniconfig/2.3.0/#files) |
| jinja2 3.1.6 | [PyPI release files](https://pypi.org/project/Jinja2/3.1.6/#files) |
| jsonschema 4.23.0 | [PyPI release files](https://pypi.org/project/jsonschema/4.23.0/#files) |
| jsonschema-specifications 2025.9.1 | [PyPI release files](https://pypi.org/project/jsonschema-specifications/2025.9.1/#files) |
| librt 0.7.4 | [PyPI release files](https://pypi.org/project/librt/0.7.4/#files) |
| markdown-it-py 4.0.0 | [PyPI release files](https://pypi.org/project/markdown-it-py/4.0.0/#files) |
| markupsafe 3.0.3 | [PyPI release files](https://pypi.org/project/markupsafe/3.0.3/#files) |
| mdurl 0.1.2 | [PyPI release files](https://pypi.org/project/mdurl/0.1.2/#files) |
| mypy 1.19.1 | [PyPI release files](https://pypi.org/project/mypy/1.19.1/#files) |
| mypy-extensions 1.1.0 | [PyPI release files](https://pypi.org/project/mypy-extensions/1.1.0/#files) |
| numpy 2.2.6 | [PyPI release files](https://pypi.org/project/numpy/2.2.6/#files) |
| packaging 25.0 | [PyPI release files](https://pypi.org/project/packaging/25.0/#files) |
| pandas 2.3.3 | [PyPI release files](https://pypi.org/project/pandas/2.3.3/#files) |
| pathspec 0.12.1 | [PyPI release files](https://pypi.org/project/pathspec/0.12.1/#files) |
| pillow 11.3.0 | [PyPI release files](https://pypi.org/project/pillow/11.3.0/#files) |
| pluggy 1.6.0 | [PyPI release files](https://pypi.org/project/pluggy/1.6.0/#files) |
| pydantic 2.12.5 | [PyPI release files](https://pypi.org/project/pydantic/2.12.5/#files) |
| pydantic-core 2.41.5 | [PyPI release files](https://pypi.org/project/pydantic_core/2.41.5/#files) |
| pygments 2.20.0 | [PyPI release files](https://pypi.org/project/pygments/2.20.0/#files) |
| pymupdf 1.26.7 | [PyPI release files](https://pypi.org/project/pymupdf/1.26.7/#files) |
| pytest 9.0.2 | [PyPI release files](https://pypi.org/project/pytest/9.0.2/#files) |
| pytest-cov 7.0.0 | [PyPI release files](https://pypi.org/project/pytest-cov/7.0.0/#files) |
| python-dateutil 2.9.0.post0 | [PyPI release files](https://pypi.org/project/python-dateutil/2.9.0.post0/#files) |
| pytz 2025.2 | [PyPI release files](https://pypi.org/project/pytz/2025.2/#files) |
| pyyaml 6.0.2 | [PyPI release files](https://pypi.org/project/PyYAML/6.0.2/#files) |
| referencing 0.37.0 | [PyPI release files](https://pypi.org/project/referencing/0.37.0/#files) |
| reportlab 4.4.7 | [PyPI release files](https://pypi.org/project/reportlab/4.4.7/#files) |
| rich 14.2.0 | [PyPI release files](https://pypi.org/project/rich/14.2.0/#files) |
| rpds-py 0.30.0 | [PyPI release files](https://pypi.org/project/rpds-py/0.30.0/#files) |
| ruff 0.14.10 | [PyPI release files](https://pypi.org/project/ruff/0.14.10/#files) |
| scipy 1.16.3 | [PyPI release files](https://pypi.org/project/scipy/1.16.3/#files) |
| setuptools 84.0.0 | [PyPI release files](https://pypi.org/project/setuptools/84.0.0/#files) |
| shellingham 1.5.4 | [PyPI release files](https://pypi.org/project/shellingham/1.5.4/#files) |
| six 1.17.0 | [PyPI release files](https://pypi.org/project/six/1.17.0/#files) |
| starlette 0.50.0 | [PyPI release files](https://pypi.org/project/starlette/0.50.0/#files) |
| tabulate 0.9.0 | [PyPI release files](https://pypi.org/project/tabulate/0.9.0/#files) |
| tokenizers 0.22.2 | [PyPI release files](https://pypi.org/project/tokenizers/0.22.2/#files) |
| tqdm 4.67.3 | [PyPI release files](https://pypi.org/project/tqdm/4.67.3/#files) |
| typer 0.20.1 | [PyPI release files](https://pypi.org/project/typer/0.20.1/#files) |
| typing-extensions 4.15.0 | [PyPI release files](https://pypi.org/project/typing-extensions/4.15.0/#files) |
| typing-inspection 0.4.2 | [PyPI release files](https://pypi.org/project/typing-inspection/0.4.2/#files) |
| tzdata 2025.3 | [PyPI release files](https://pypi.org/project/tzdata/2025.3/#files) |
| uvicorn 0.40.0 | [PyPI release files](https://pypi.org/project/uvicorn/0.40.0/#files) |


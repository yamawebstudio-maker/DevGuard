# DevGuard

**A lightweight, dependency-free static checker for common Python security mistakes.**

DevGuard scans Python projects for likely hard-coded credentials, selected risky function calls, and syntax errors. It produces readable terminal output or JSON that can be used in automation.

> **Project status:** early-stage alpha. Findings are heuristic signals, not proof of a vulnerability. DevGuard is not a replacement for a professional security review or a mature SAST platform.

## Features

- Detects common hard-coded credential patterns (API keys, passwords and secrets).
- Flags selected calls such as `eval()`, `exec()`, `pickle.loads()`, `yaml.load()` and `subprocess.Popen()` for manual review.
- Reports Python syntax errors with file and line information.
- Skips common generated and virtual-environment directories.
- Exports machine-readable JSON.
- Includes automated tests and a GitHub Actions workflow.

## Requirements

- Python 3.10 or newer.

## Install

Clone the repository and install it:

```bash
git clone https://github.com/yamawebstudio-maker/DevGuard.git
cd DevGuard
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

Scan the current directory:

```bash
devguard scan .
```

Scan another project:

```bash
devguard scan ./my-project
```

Print JSON:

```bash
devguard scan . --json
```

Save a JSON report:

```bash
devguard scan . --output reports/devguard.json
```

## Run tests

```bash
python -m pytest
```

Run the linter:

```bash
ruff check .
```

## Example output

```text
DevGuard report — sample-project
================================================
Python files scanned : 12
Files skipped        : 0
Findings             : 1
High / Medium / Low  : 1 / 0 / 0

[HIGH] app/config.py:4 possible-api-key
  Possible hard-coded credential detected.

Note: DevGuard uses heuristic checks; review every finding manually.
```

## Detection rules

| Rule | Severity | Meaning |
| --- | --- | --- |
| `possible-api-key` | High | A string resembling a hard-coded API key or token was found. |
| `possible-password` | High | A password-like assignment was found. |
| `possible-secret` | High | A secret-like assignment was found. |
| `private-key-marker` | High | A private-key header was found in source text. |
| `dynamic-eval` / `dynamic-exec` | Medium | Dynamic code execution needs review. |
| `unsafe-deserialization` | Medium | A deserialization call needs review. |
| `subprocess-review` | Medium | A subprocess call needs review. |
| `python-syntax-error` | Medium | Python source could not be parsed. |

## Limitations

- Pattern matching can produce false positives and miss credentials written in unusual formats.
- A flagged function is not automatically exploitable; context matters.
- The current version scans Python source files only.
- It does not execute scanned code and does not send source code anywhere.
- Review results before making security decisions.

## Contributing

Issues and pull requests are welcome. Please include tests for new detection rules and explain known false-positive cases.

## License

MIT. See [LICENSE](LICENSE).

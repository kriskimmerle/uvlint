# uvlint

Lint [uv](https://github.com/astral-sh/uv) configuration for security and best practices.

Checks `pyproject.toml` `[tool.uv]` sections and `uv.toml` files.

## Why?

uv is rapidly becoming the default Python package manager. But misconfigured uv settings can lead to:
- **Security issues** — HTTP indexes, disabled TLS, credential leaks
- **Build failures** — missing files, invalid workspace paths
- **Performance problems** — suboptimal resolution strategies

`uvlint` catches these issues before they cause problems.

## Installation

```bash
pip install uvlint

# Or with pipx
pipx install uvlint
```

## Usage

```bash
# Lint current directory
uvlint

# Lint specific directory
uvlint /path/to/project

# JSON output
uvlint --format json

# CI mode: fail if any issues
uvlint --check

# Require minimum score
uvlint --min-score 80
```

## Example Output

```
uvlint Report
==================================================

Files checked: pyproject.toml

Errors (2):
  ✗ [UV001] Index URL uses HTTP: http://insecure.example.com/simple
    pyproject.toml [tool.uv.index-url]
    → Use HTTPS for package indexes
  ✗ [UV006] dev-dependencies defined but no dependency-groups - may leak to production
    pyproject.toml [tool.uv.dev-dependencies]
    → Use [dependency-groups] for proper dev/prod separation

Warnings (3):
  ⚠ [UV005] Workspace member path does not exist: packages/missing
    pyproject.toml [tool.uv.workspace.members]
  ⚠ [UV007] Resolution strategy 'lowest' may cause compatibility issues
    pyproject.toml [tool.uv.resolution]
    → Consider 'highest' or 'lowest-direct' for better compatibility
  ⚠ [UV013] Native TLS disabled - using less secure rustls
    pyproject.toml [tool.uv.native-tls]
    → Enable native-tls for better security

Score: 45/100 (F)
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| UV001 | Error | HTTP index URL is insecure |
| UV002 | Warning | Index URL points to untrusted mirror |
| UV003 | Warning | Override allows older package version |
| UV004 | Info | No Python version constraint specified |
| UV005 | Warning | Workspace member path does not exist |
| UV006 | Error | Dev dependency group may leak to production |
| UV007 | Warning | Resolution strategy may cause conflicts |
| UV010 | Error | Constraint file not found |
| UV011 | Warning | Override file not found |
| UV012 | Info | Large number of overrides |
| UV013 | Warning | Native TLS disabled |
| UV014 | Error | Keyring disabled with authenticated index |
| UV015 | Warning | Link mode 'copy' is slower |

## CI Integration

```yaml
# GitHub Actions
- name: Lint uv config
  run: |
    pip install uvlint
    uvlint --check --min-score 70
```

## Files Checked

- `pyproject.toml` — `[tool.uv]` section
- `uv.toml` — project-level uv config
- `.uv/uv.toml` — user config in project

## Options

```
positional arguments:
  path                  Directory to lint (default: current directory)

options:
  -f, --format          Output format: human, json
  --check               Exit non-zero if any issues found
  --min-score N         Exit non-zero if score below N
  --no-color            Disable colored output
  --version             Show version
```

## Score Grading

| Score | Grade | Meaning |
|-------|-------|---------|
| 90-100 | A | Excellent configuration |
| 80-89 | B | Good, minor improvements possible |
| 70-79 | C | Acceptable, some issues |
| 60-69 | D | Poor, needs attention |
| 0-59 | F | Critical issues found |

## Requirements

- Python 3.9+ (3.11+ for native TOML, or install `tomli`)

## License

MIT

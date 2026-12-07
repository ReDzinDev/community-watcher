# community-watcher

Self-hosted Discord security watcher with minimum permissions.

## Development

Runtime dependencies are pinned with SHA-256 hashes in `requirements.lock`, generated with `pip-compile --generate-hashes --output-file=requirements.lock pyproject.toml`.

```bash
python -m venv .venv
pip install -e .[dev]
ruff check .
ruff format --check .
pyright
pytest -q
```

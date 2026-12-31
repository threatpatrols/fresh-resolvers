# Fresh Resolvers (`runner` branch)

This branch holds the collector code, offline unit tests, and GitHub Actions workflow for **[threatpatrols/fresh-resolvers](https://github.com/threatpatrols/fresh-resolvers)**.

- **Looking for the daily DNS resolver lists?** Switch to the [`main`](https://github.com/threatpatrols/fresh-resolvers/tree/main) branch.
- **How publishing works:** [`.github/workflows/collect.yml`](.github/workflows/collect.yml) checks out `runner`, runs [`bin/collect-resolvers.py`](bin/collect-resolvers.py), and publishes a flattened orphan snapshot (`resolvers/`, generated `README.md`, and `collect.yml`) to `main` daily.

## Local Development

```bash
make setup    # create isolated uv venv and sync dependencies
make check    # ruff lint + format check + offline pytest suite
make dry-run  # quick live validation dry-run against AU & GB
```

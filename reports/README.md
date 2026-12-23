# reports

Analysis and graphs of network usage, read from PostgreSQL. Meant to run on
your main computer, not on the server.

- `src/netanalysis_reports/`: reusable queries and plotting code
- `notebooks/`: Jupyter notebooks for exploring the data
- `output/`: generated reports (ignored by git)

## Set up

From this folder:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[notebook]"
jupyter lab
```

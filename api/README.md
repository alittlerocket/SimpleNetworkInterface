# api

FastAPI service that reads the network usage database. Meant to run all the
time on the server, next to PostgreSQL.

## Set up and run

From this folder:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
uvicorn netanalysis_api.main:app --reload
```

Then open http://127.0.0.1:8000/health or the interactive docs at http://127.0.0.1:8000/docs.

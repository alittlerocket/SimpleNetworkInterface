from fastapi import FastAPI

app = FastAPI(title="Net Analysis API")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

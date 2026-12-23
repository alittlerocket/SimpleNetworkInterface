# Architecture

Capture -> Decode -> Aggregate -> Analyze -> UI

## Components

```
switch mirror port
        |
        v
[capture]  C++ agent      Capture -> Decode -> Aggregate
        | writes
        v
[db]       PostgreSQL     per-device usage, per time window
        ^ reads              ^ reads
        |                    |
[api]  FastAPI           [reports]  pandas / matplotlib    Analyze -> UI
```

- **capture** runs on the machine connected to the switch's mirror port. It needs
  root or `CAP_NET_RAW`, so it is kept separate from everything else.
- **db** is the only thing the components share. Its schema lives in `db/migrations/`.
- **api** runs on the server next to PostgreSQL.
- **reports** runs on a main computer, so the server never needs the heavy analysis libraries.

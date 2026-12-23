# db

The PostgreSQL schema. It is the contract between the capture agent (which
writes) and the API and reports (which read), so it lives here rather than in
any one of them.

## Migrations

Each change to the schema is a new SQL file in `migrations/`, numbered in the
order it is applied:

```
migrations/0001_init.sql
migrations/0002_add_bytes_received.sql
```

Never edit a migration that has already been applied to the database. Add a
new one instead.

Apply a migration by hand:

```sh
psql -h <server> -U <user> -d netanalysis -f migrations/0001_init.sql
```

# deploy

Notes and config for the machines this runs on, so the setup can be rebuilt:

- systemd unit files for the capture agent and the API
- PostgreSQL settings (`postgresql.conf` changes, `pg_hba.conf` access rules)
- the switch's port mirroring setup

Never put passwords here. Keep them in a `.env` file, which git ignores.

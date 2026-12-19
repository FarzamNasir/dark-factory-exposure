# Exposure stage 2 — run

Build and start (from this folder):

    docker build -t exposure-stage-2 .
    docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-2

The service listens on `0.0.0.0:$PORT`; `GET /health` answers 200 when ready. State is a
write-ahead log in `/data` (override with `DATA_DIR`), fsynced before every response, so it
survives a restart or `kill -9`. Python 3.12 standard library only; nothing is fetched at run time.

Local run without Docker: `PORT=8080 DATA_DIR=./data python app/server.py`.

The operations dashboard is served at `/dashboard` (no token needed to load the page; the ops
token is typed into it).

# BACKEND SETUP

1. cp .env.example .env 2. mysql < migrations/001_init.sql 3. cargo run -p ag-api (127.0.0.1:8080) 4. login owner@acme.id/password123. Optional DATABASE_URL -> MySQL pool (prod); without it runs in-memory demo store.

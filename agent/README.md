# Argus ingest agent

`argus_agent.py` ships log lines to Argus as they are written. It is one file
with no dependencies beyond the Python standard library (3.9 or newer), so you
copy it onto the machine that writes the logs and run it there.

## 1. Get a key

Each log source gets its own API key. An admin creates one through the API:

```bash
curl -X POST https://argus.example.com/api/sources \
  -H "Authorization: Bearer $ADMIN_JWT" -H 'Content-Type: application/json' \
  -d '{"name": "web-01", "type": "nginx"}'
# -> {"source": {...}, "key": {"id": 1, "prefix": "1a2b3c4d", ...},
#     "api_key": "argus_1a2b3c4d_..."}
```

Or from the backend container:

```bash
docker compose exec backend python -m app.cli create-ingest-key --source web-01
```

The full key is shown **once**. Argus stores only its SHA-256 hash and the
8-character prefix, which identifies the key in listings. Everything the
agent sends is filed under the key's source.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/sources` | Sources and their keys' metadata (prefix, last used, revoked) |
| `POST` | `/api/sources` | New source plus its first key |
| `POST` | `/api/sources/{id}/keys` | Another key for a source |
| `DELETE` | `/api/sources/{id}/keys/{key_id}` | Revoke a key |

All of these need the admin role. To rotate a key, issue a new one, switch the
agent over to it, then revoke the old one.

## 2. Run the agent

```bash
export ARGUS_URL=https://argus.example.com
export ARGUS_API_KEY=argus_1a2b3c4d_...
python3 argus_agent.py /var/log/auth.log /var/log/nginx/access.log
```

- **Files** are followed like `tail -F`. The agent picks up rotation (the old
  file is read to its end before it switches to the new one) and truncation.
  A file listed before it exists is picked up once it appears.
- **Where it starts.** A file the agent has never seen is read from its end,
  so only new lines are sent. Pass `--from-start` to send what is already in
  the file, or `--once` to send a file's current contents and exit.
- **stdin.** Pass `-` to read a pipe, for example syslog from journald:
  `journalctl -f -o short | python3 argus_agent.py -`.
- **Formats** are detected line by line, so one file or pipe can mix them:
  `auth.log`, nginx/Apache, Suricata EVE JSON, and free text through the
  generic extractor. Blank lines are skipped. They never end a batch or stop
  the agent reading. `--source-type nginx` forces a single parser instead.
- **Delivery is at least once.** Read positions go to a state file
  (`--state`, default `argus-agent.state.json`) only after Argus accepts a
  batch. After a crash or restart the agent resumes from there, so a line may
  be sent twice but is never skipped. Lines read from stdin have no position,
  so anything unsent when the agent stops is lost.
- **Retries.** When Argus is unreachable, returns a 5xx, or rate-limits the
  agent (429), it retries with exponential backoff up to 60 s and honours
  `Retry-After`. A rejected or revoked key (401/403) stops the agent with
  exit code 2. So does a batch Argus refuses as invalid.
- **Batches** go out every `--flush-interval` seconds (default 2) or at
  `--batch-lines` lines (default 500), whichever comes first. The server
  accepts at most 5000 lines per batch and 16 KiB per line; the agent cuts
  longer lines down to that size.

Use `https` in production: the key is a bearer credential, and the agent
warns if you send it over plain `http` to anything but localhost.

### As a systemd service

```ini
# /etc/systemd/system/argus-agent.service
[Unit]
Description=Argus ingest agent
After=network-online.target

[Service]
Environment=ARGUS_URL=https://argus.example.com
EnvironmentFile=/etc/argus-agent.env          # ARGUS_API_KEY=argus_...
ExecStart=/usr/bin/python3 /opt/argus/argus_agent.py \
    --state /var/lib/argus-agent/state.json /var/log/auth.log /var/log/nginx/access.log
StateDirectory=argus-agent
Restart=on-failure
# Read access to the logs, nothing else.
DynamicUser=yes
SupplementaryGroups=adm

[Install]
WantedBy=multi-user.target
```

`Restart=on-failure` also restarts the agent after exit code 2. Check
`journalctl -u argus-agent` if a key has been revoked.

## Limits on the server

- Each key may send 120 batches a minute (`AGENT_RATE_LIMIT_PER_KEY`).
- Requests with a bad key are limited per client IP at the
  `AUTH_RATE_LIMIT_PER_IP` rate (20 a minute by default). That budget is
  separate from login's, and the limit stops keys being guessed at speed.

## Tests

```bash
python3 -m unittest discover -s agent/tests
```

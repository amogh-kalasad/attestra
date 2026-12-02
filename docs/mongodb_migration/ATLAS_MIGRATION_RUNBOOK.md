# MongoDB Atlas migration runbook (Docker Compose runtime)

Attestra's Docker Compose stack no longer runs a MongoDB server. The `mongo` and `mongo-init`
services and the `mongo-data` volume were removed from `compose.yaml`. `migrate`, `api`,
`worker` and `worker-2` all connect to the external MongoDB Atlas cluster named by
`ATTESTRA_MONGODB_URI`. MongoDB is still Attestra's only database: the persistence code,
transactions, GridFS and migrations did not change.

| | Before | After |
|---|---|---|
| Database server | `mongo` container (`mongo:7.0`, `--replSet rs0`) | MongoDB Atlas (external, managed) |
| Replica set init | `mongo-init` one-shot (`rs.initiate`) | Atlas manages the replica set |
| Data | `mongo-data` named volume (`<project>_mongo-data`) | Atlas cluster storage + Atlas backups |
| URI in Compose | hardcoded `mongodb://mongo:27017/?replicaSet=rs0` | `${ATTESTRA_MONGODB_URI:?...}` from root `.env` / shell |
| Startup order | mongo → mongo-init → migrate → api → (scanner-pull) → workers | migrate → api → (scanner-pull) → workers |

Never paste the URI into tickets, chats, logs or Git. The commands below read it from `.env`
into a shell variable without printing it.

## 1. Atlas prerequisites (both scenarios)

1. **Cluster.** Create a cluster (M10+ recommended for production; M0/Flex work for evaluation).
   Atlas clusters are replica sets, so multi-document transactions work.
2. **Database user.** Atlas → Database Access → Add user, password auth.
   - Least privilege: `readWrite` + `dbAdmin` on the Attestra database (default `attestra`).
     That covers migrations, index builds, GridFS and the `_attestra_write_probe` check.
   - For `mongorestore` (Scenario B) the user also needs to create the collections/indexes in
     that database (the same roles suffice when restoring a single database).
3. **Network access.** Atlas → Network Access → add the public egress IP of the Docker host
   (find it with `curl https://checkip.amazonaws.com`). Prefer VPC peering / PrivateLink in
   production. Avoid `0.0.0.0/0`.
4. **Connection string.** Atlas → Connect → Drivers → Python. It looks like:
   `mongodb+srv://USER:PASSWORD@CLUSTER.xxxxx.mongodb.net/?retryWrites=true&w=majority&appName=attestra`
   - URL-encode the password if it has `@ : / ? # [ ] % +` or spaces:
     `python -c "import urllib.parse,getpass; print(urllib.parse.quote_plus(getpass.getpass('pw: ')))"`
   - Do not add `directConnection=true` (it breaks SRV/replica-set discovery).
   - `mongodb+srv://` turns TLS on automatically. Never add `tls=false`,
     `tlsInsecure=true` or `tlsAllowInvalidCertificates=true`.
5. **Configure `.env`** (root of the repo; git-ignored). Edit it in an editor and set:

   ```dotenv
   ATTESTRA_MONGODB_URI=mongodb+srv://USER:URL_ENCODED_PASSWORD@CLUSTER.xxxxx.mongodb.net/?retryWrites=true&w=majority&appName=attestra
   ATTESTRA_MONGODB_DB=attestra
   ATTESTRA_MONGODB_GRIDFS_BUCKET=attestra_artifacts
   # Optional (recommended over the internet):
   ATTESTRA_MONGODB_TLS=true
   ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS=10000
   ATTESTRA_MONGODB_CONNECT_TIMEOUT_MS=10000
   ```

   Keep `ATTESTRA_TEST_MONGODB_URI` pointing at a local/disposable replica set, never at Atlas
   production: tests create and drop `attestra_test_*` databases.
   Keep `ATTESTRA_SESSION_SECRET`, `ATTESTRA_API_KEY_PEPPER`, `ATTESTRA_CREDENTIAL_FERNET_KEY`
   and the report signing key exactly as they are. Encrypted credentials and API keys stored in
   MongoDB are useless without the same secrets.
6. **Preflight** (prints a classification only, never the value):

   ```bash
   python scripts/check_mongo_uri.py --env-file .env
   docker compose config --quiet && echo "compose OK"
   ```

   Do not run `docker compose config` without `--quiet`: it prints the resolved URI.

## 2. Scenario A: fresh Atlas deployment (no data to keep)

```bash
python scripts/check_mongo_uri.py --env-file .env
docker compose build migrate api worker worker-2
docker compose up -d migrate api worker worker-2 scanner-pull
docker compose ps                      # migrate + scanner-pull "Exited (0)"; api/worker/worker-2 healthy
docker compose logs --tail=200 migrate # expect "MongoDB ready."
docker compose exec api attestra healthcheck --role api && echo "api healthy"
curl -fsS http://127.0.0.1:8000/api/ready
curl -fsS http://127.0.0.1:8000/api/health   # mongo.ok=true, is_writable_primary=true
docker compose exec api attestra user add admin --role admin --password "<strong password>"
```

Then log in, create an engagement, queue a scan and generate a report to validate end to end.
In Atlas → Metrics/Real Time you should see connections from the Docker host.

## 3. Scenario B: move existing local MongoDB data to Atlas

The old local database lives in the named volume `<project>_mongo-data` (on the reference
laptop: `attestra_mongo-data`, container `attestra-mongo-1`). Do these steps **before**
starting the new Compose file, while the old `mongo` container is still running.

### 3.1 Identify and check the source

PowerShell (Windows):

```powershell
docker ps -a --filter "name=mongo" --format "{{.Names}}  {{.Image}}  {{.Status}}"
docker volume ls --filter "name=mongo-data"
docker exec attestra-mongo-1 mongosh --quiet --eval "db.adminCommand({ping:1}).ok; rs.status().myState"
# list databases and sizes
docker exec attestra-mongo-1 mongosh --quiet --eval "db.adminCommand({listDatabases:1}).databases.forEach(d=>print(d.name, d.sizeOnDisk))"
```

`ping` must print `1` and `myState` `1` (PRIMARY). If the old container is stopped, start only
it: `docker start attestra-mongo-1` (do not run `docker compose up` with the new file first).

### 3.2 Back up (outside the container) and verify

```powershell
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
New-Item -ItemType Directory -Force .migration_backups | Out-Null      # git- and docker-ignored
# Full instance dump (all databases) as a gzip archive inside the container, then copy it out.
docker exec attestra-mongo-1 mongodump --archive=/tmp/attestra-$ts.archive.gz --gzip
docker cp attestra-mongo-1:/tmp/attestra-$ts.archive.gz .migration_backups/
docker exec attestra-mongo-1 rm -f /tmp/attestra-$ts.archive.gz
Get-FileHash .migration_backups/attestra-$ts.archive.gz -Algorithm SHA256 |
  Format-List | Out-File .migration_backups/attestra-$ts.archive.gz.sha256.txt
# Integrity: a dry-run restore reads every document in the archive.
docker run --rm -v "${PWD}/.migration_backups:/backup:ro" mongo:7.0 `
  mongorestore --archive=/backup/attestra-$ts.archive.gz --gzip --dryRun --objcheck
# Source counts for later comparison
docker exec attestra-mongo-1 mongosh attestra --quiet --eval `
  "db.getCollectionNames().sort().forEach(c=>print(c, db[c].countDocuments({}), db[c].getIndexes().length))" |
  Out-File .migration_backups/source-counts-$ts.txt
```

Bash equivalent: same commands with `ts=$(date +%Y%m%d-%H%M%S)`, `"$PWD"` and `\` line
continuations. If your database name is not `attestra`, replace it everywhere.

Also keep a copy of the archive off the machine (encrypted storage). It contains user accounts,
hashed API keys and encrypted target credentials. Optionally take a cold copy of the volume
after the old container is stopped:
`docker run --rm -v attestra_mongo-data:/data/db:ro -v "${PWD}/.migration_backups:/backup" alpine tar czf /backup/mongo-data-volume-$ts.tgz -C /data/db .`

### 3.3 Restore into Atlas

The URI is read from `.env` into a process environment variable and passed to a throwaway
`mongo:7.0` tools container by name only, so it is never echoed. The `sh -c` strings avoid
embedded double quotes on purpose (Windows PowerShell 5.1 mangles them for native commands);
`set -f` stops the shell from glob-expanding `?`/`*` in the URI or namespace pattern.

PowerShell:

```powershell
$env:ATTESTRA_MONGODB_URI = ((Get-Content .env | Where-Object { $_ -match '^\s*ATTESTRA_MONGODB_URI=' } |
  Select-Object -Last 1) -split '=', 2)[1].Trim().Trim('"').Trim("'")
python scripts/check_mongo_uri.py           # must print [OK] ... Atlas SRV
$env:ARCHIVE = "attestra-$ts.archive.gz"
docker run --rm -e ATTESTRA_MONGODB_URI -e ARCHIVE -v "${PWD}/.migration_backups:/backup:ro" mongo:7.0 `
  sh -c 'set -f; mongorestore --uri=$ATTESTRA_MONGODB_URI --archive=/backup/$ARCHIVE --gzip --nsInclude=attestra.* --stopOnError'
```

- `--nsInclude="attestra.*"` restores only the application database (skips `admin`/`local`/`config`).
- To restore under a different Atlas database name add `--nsFrom="attestra.*" --nsTo="<newdb>.*"`
  and set `ATTESTRA_MONGODB_DB=<newdb>`.
- Do not use `--drop` against a database that already holds data you want.
- **If the stack was already started on Atlas** (so `migrate` created the schema, indexes and
  `schema_migrations` in an otherwise empty Atlas database), restoring without `--drop` stops on
  duplicate `_id`s. Stop the app services first (`docker compose stop api worker worker-2`),
  confirm nothing you need was written to Atlas yet (no new users/engagements), and add `--drop`
  so each restored collection replaces the freshly initialised one. Then run step 3.5 again.
- Indexes are recreated by `mongorestore`; `attestra init` (step 3.5) re-applies any missing ones idempotently.

### 3.4 Verify the restore (do not trust the exit code alone)

```powershell
# Same counting script for source and target (database name: attestra).
Set-Content -Encoding ascii .migration_backups/counts.js `
  'const d = db.getSiblingDB("attestra"); d.getCollectionNames().sort().forEach(c => print(c, d[c].countDocuments({}), d[c].getIndexes().length));'
docker run --rm -e ATTESTRA_MONGODB_URI -v "${PWD}/.migration_backups:/backup:ro" mongo:7.0 `
  sh -c 'set -f; mongosh $ATTESTRA_MONGODB_URI --quiet /backup/counts.js' |
  Out-File .migration_backups/atlas-counts-$ts.txt
Compare-Object (Get-Content .migration_backups/source-counts-$ts.txt) (Get-Content .migration_backups/atlas-counts-$ts.txt)
```

No output from `Compare-Object` means every collection has the same document and index count.
Also check:

- GridFS: `attestra_artifacts.files` and `attestra_artifacts.chunks` counts match, and the sum of
  `length` in `.files` matches (`d.attestra_artifacts.files.aggregate([{$group:{_id:null,b:{$sum:"$length"}}}])`).
- `schema_migrations` has the same revision ids as the source.
- Users / memberships / api_keys counts match.
- After the stack is up (3.5): log in as an existing user, open an existing report and download
  an artifact (GridFS read), and open a stored target credential (decrypts with the unchanged
  `ATTESTRA_CREDENTIAL_FERNET_KEY`). Verify an old signed report still verifies.

### 3.5 Switch the stack to Atlas

```powershell
docker compose config --quiet; if ($LASTEXITCODE -eq 0) { "compose OK" }
docker compose build migrate api worker worker-2
docker compose up -d migrate api worker worker-2 scanner-pull
docker compose ps
docker compose logs --tail=200 migrate
docker compose logs --tail=200 api
docker compose logs --tail=200 worker
docker compose logs --tail=200 worker-2
docker compose exec api attestra healthcheck --role api; if ($LASTEXITCODE -eq 0) { "api healthy" }
curl.exe -fsS http://127.0.0.1:8000/api/ready
curl.exe -fsS http://127.0.0.1:8000/api/health
```

Compose warns that `mongo` / `mongo-init` are orphan containers. That is expected: the old
`attestra-mongo-1` keeps running (untouched) until you decommission it. Do **not** pass
`--remove-orphans` until Atlas has been accepted.

`attestra init` (the `migrate` service) is idempotent and lease-locked: on a restored database it
only applies revisions missing from `schema_migrations`, then performs a single-document write
probe (`_attestra_write_probe`) and a replica-set/transaction capability check. It exits
non-zero (and `api` does not start) when Atlas is unreachable, the user is read-only, or there
is no writable primary.

### 3.6 Decommission the old local MongoDB (only after acceptance)

Checklist first: Atlas holds the data (3.4), api and both workers are healthy on Atlas (3.5),
`migrate` exited 0, the backup archive + checksum exist, and the volume is kept until sign-off.

The new `compose.yaml` no longer defines `mongo`/`mongo-init`, so `docker compose stop mongo`
does not work any more. Stop and remove the old containers by name:

```powershell
docker stop attestra-mongo-1
docker rm attestra-mongo-1 attestra-mongo-init-1
```

Do **not** run `docker compose down -v`. Do **not** remove the `attestra_mongo-data` volume until
the migration is formally accepted and the backup has been restored successfully at least once.
When that time comes, removal is a deliberate manual step:
`docker volume rm attestra_mongo-data` (irreversible).

Rollback (before decommissioning): changing `ATTESTRA_MONGODB_URI` alone is not enough,
because the new Compose file has no `mongo` service. Restore the previous Compose file
(`git checkout <previous-commit> -- compose.yaml`) and run `docker compose up -d`. The old
volume still holds the pre-migration data; writes made on Atlas after the switch are not in it.

## 4. Troubleshooting

`attestra init` and the API log a sanitized `mongo_connect_failed` event / error with a hint
category and the target host (never the user or password).

| Hint / symptom | Cause | Fix |
|---|---|---|
| `invalid_uri` / "must be escaped" | Unencoded special characters in user/password | URL-encode them (section 1.4) |
| `dns` / "DNS query name does not exist" | Wrong cluster host, or DNS/SRV lookups blocked | Copy the host from Atlas → Connect; check `nslookup -type=SRV _mongodb._tcp.<cluster-host>`; corporate DNS/VPN may block SRV |
| `authentication` / "bad auth" | Wrong user/password, or user scoped to another DB | Reset the Atlas user password; check roles on `ATTESTRA_MONGODB_DB` |
| `network` / ServerSelectionTimeoutError | IP not on the Atlas Network Access list, or outbound 27017 blocked | Add the host's egress IP; test `Test-NetConnection <shard-host> -Port 27017` |
| `tls` / certificate errors | TLS interception proxy or missing CA bundle | Provide the corporate CA via `ATTESTRA_MONGODB_TLS_CA_FILE` (mounted into the containers); never disable verification |
| Compose: "ATTESTRA_MONGODB_URI must be configured" | Missing/empty in `.env` and shell | Set it in root `.env` (section 1.5) |
| API container unhealthy, `/api/health` shows `mongo.ok: false` | Atlas unreachable at runtime | See the rows above; workers wait for a healthy API |
| `migrate` exits 1 "transactions require a replica set" | URI points at a standalone server | Use the Atlas cluster URI |
| Containers try `127.0.0.1:27017` | `.env` still has the old localhost URI | Replace it with the Atlas URI; `scripts/check_mongo_uri.py` flags this |

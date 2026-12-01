# Rollback and recovery

## Application rollback

Every deployment is a Helm revision pinned to an image digest, and ECR tags are immutable, so rolling back restores the exact previous image and configuration.

- **Automatic.** `helm upgrade --atomic` reverts if the rollout does not become ready. The release workflow also runs `helm rollback` when `/api/ready` fails after deployment.
- **Manual through CI.** Run **Actions > Release** with `rollback_to=<revision>`. It needs the same environment approval.
- **Manual with kubectl access:**

  ```bash
  helm history attestra -n attestra
  helm rollback attestra <revision> -n attestra --wait
  curl -fsS https://<host>/api/ready
  ```

### Database migrations and rollback

MongoDB migrations are additive and idempotent. They never drop data (see `attestra/persistence/mongo/migrations`). An older application version runs against a newer schema, so rolling back the application does not need a database rollback. Migrations are recorded in `schema_migrations`, and the `migration_locks` collection prevents concurrent runs. If a lock holder crashes, its lease expires after `ATTESTRA_MIGRATION_LOCK_LEASE_S` (600 s by default).

## Backups

| Data | Backup | Restore test |
|---|---|---|
| MongoDB | Atlas continuous backup (point-in-time), or `mongodump --oplog` on a schedule to the S3 data bucket (versioned and KMS-encrypted) | Restore into a scratch cluster each quarter; run `attestra init` and `/api/ready` |
| `/data` volume (sealed reports, exports, scan artefacts) | EBS snapshots through AWS Backup (daily, 35-day retention), or `aws s3 sync /data s3://<bucket>/data-backup/` from a CronJob | Restore the snapshot into a new PVC and mount it on a scratch release |
| Secrets | Secrets Manager versions (KMS) | Confirm the previous version is retrievable |
| Report signing keys | Keep every retired public key in `ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS` | `attestra verify-report` on an old report |

MongoDB and `/data` must be restored **from the same point in time**. Report documents reference sealed files on `/data` by path.

## Disaster scenarios

| Scenario | Recovery |
|---|---|
| Pod or node failure | Kubernetes reschedules. The worker re-queues jobs whose heartbeat went stale (`ATTESTRA_JOB_STALE_HEARTBEAT_S`). The EBS volume re-attaches in the same AZ. |
| AZ loss | The EBS volume is AZ-bound: restore the latest `/data` snapshot into another AZ and redeploy. MongoDB Atlas multi-AZ fails over automatically. |
| Bad release | Helm rollback (above) |
| Compromised secret | Rotate it (`docs/PRODUCTION_OPERATIONS.md#secrets-rotation`), roll the pods, and review the audit log |
| Accidental data deletion | MongoDB point-in-time restore, plus the matching `/data` snapshot |

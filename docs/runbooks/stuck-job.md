# Runbook: Stuck Job

## Symptoms
- A `checkpoint.create`, `checkpoint.restore`, `image.build`, or `sandbox.hydrate` job remains `running` longer than expected.

## Diagnosis
```bash
strata job get <job-id>
journalctl -u stratad -n 100 --no-pager
```

## Remediation
1. Request cooperative cancellation: `curl -X POST --unix-socket /run/strata/strata.sock http://unix/v1/jobs/<job-id>:cancel`.
2. Check if upstream `BlobStore` or network is unreachable (jobs back off with jitter on retryable errors).
3. If the job is still wedged after cancel timeout, restart `stratad` — all lifecycle jobs are crash-safe and reconciled on startup (`checkpoint_runs`, `restore_runs`, `eviction_runs`, `clone_runs`).

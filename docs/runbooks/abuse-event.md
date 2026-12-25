# Runbook: Abuse Event (`abuse.suspect`)

## Symptoms
- Event `abuse.suspect` emitted or `strata_abuse_suspect_total` counter increases.

## Diagnosis
Inspect the event payload for:
- `sandbox_id`, `owner_id`
- `signal` (`cpu_sustained`, `conn_rate`, `port_scan`, `blocked_port_hits`, `bw_saturation`)
- `observed`, `threshold`, `window_s`, `throttled`

```bash
strata stats <sandbox-id>
strata logs --tail 100 <sandbox-id>
```

## Remediation
1. If `abuse.auto_throttle` is enabled, verify whether CPU/egress limits were lowered.
2. Remember R12: Strata detects and optionally throttles; account suspension/customer notification belongs to the caller platform (Hearth).
3. Restore normal limits via `PATCH /v1/sandboxes/{id}` once triaged and resolved.

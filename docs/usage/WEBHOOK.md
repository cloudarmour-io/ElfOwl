# Outbound Webhook Pusher

elf-owl can push every enriched event to an HTTP ingest service you run, such as an analytics, SIEM or alerting pipeline. Events are batched and sent as JSON arrays with `POST`.

## Enable it

With environment variables (no YAML edit needed):

```bash
export OWL_WEBHOOK_ENABLED=true
export OWL_WEBHOOK_TARGET_URL=http://my-ingest-host:8888/events
```

Or in `config/elf-owl.yaml`:

```yaml
agent:
  webhook:
    enabled: false
    target_url: ""                # Required when enabled
    batch_size: 100               # Max events per POST body
    flush_interval: 5s            # Flush timer
    timeout: 10s                  # HTTP client timeout per POST
    # headers:
    #   Authorization: "Bearer <token>"
```

## Payload

Each POST body is an array of `WebhookEvent` records:

```json
[
  {
    "type": "tls",
    "timestamp": "2026-04-29T12:00:00Z",
    "cluster_id": "prod-us-east-1",
    "node_name": "node-1",
    "kubernetes": { "pod_name": "...", "namespace": "...", ... },
    "tls": { "ja3": "...", "sni": "example.com", ... },
    "violations": [{ "control_id": "CIS_4.2.6", "severity": "HIGH", ... }]
  }
]
```

Context fields populated per event type:

| `type` | Populated context fields |
|---|---|
| `process` | `process`, `kubernetes`, `container` |
| `network` | `network`, `kubernetes`, `container` |
| `dns` | `dns`, `kubernetes`, `container` |
| `file` | `file`, `kubernetes`, `container` |
| `capability` | `capability`, `kubernetes`, `container` |
| `tls` | `tls`, `kubernetes`, `container` |

All types include `violations` when CIS rules matched.

## Troubleshooting

**No events are sent**

- Confirm `OWL_WEBHOOK_ENABLED=true` and that `OWL_WEBHOOK_TARGET_URL` is non-empty. A missing target URL stops the agent at startup with `webhook.enabled=true requires webhook.target_url to be set`.
- Look for `webhook pusher started` in the agent log at startup, and `webhook batch pushed` at debug level.
- `webhook push failed` means the listener is unreachable: check that the target host and port are up.

**Batches don't arrive at the listener**

- Start the listener before the agent; the agent doesn't buffer across listener restarts.
- The default `flush_interval` is 5 s, so wait at least one interval after generating events.
- Run with debug logging and look for `webhook batch pushed`.
- The listener must return HTTP 2xx. A 4xx or 5xx response is logged as a warning and that batch is dropped.

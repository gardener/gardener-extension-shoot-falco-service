# Falco Talon Integration

[Falco Talon](https://github.com/falcosecurity/falco-talon) is a response engine for Falco. When Falco detects a security event, Talon can automatically respond — for example by killing the offending pod, labeling a namespace, or tainting a node.

## Architecture

```
Falco DaemonSet --> Falcosidekick Deployment --> Talon Deployment
  (syscall events)     (HTTP webhook output)       (response actions)
```

Talon is deployed as a single-replica Deployment in `kube-system` on the shoot cluster. Falcosidekick forwards Falco events to Talon over HTTP (plain, not TLS — this version of Talon does not support server-side TLS).

## Enabling Talon

Add a `talon` block to the `FalcoServiceConfig` extension and reference a ConfigMap containing the Talon rules:

```yaml
spec:
  resources:
    - name: talon-rules
      resourceRef:
        apiVersion: v1
        kind: ConfigMap
        name: my-talon-rules   # ConfigMap in the shoot's project namespace
  extensions:
    - type: shoot-falco-service
      providerConfig:
        apiVersion: service.shoot.falco.extensions.gardener.cloud/v1alpha1
        kind: FalcoServiceConfig
        falcoVersion: "0.39.2"
        destinations:
          - name: logging
            enabled: true
        talon:
          enabled: true
          rules:
            resourceName: talon-rules
```

Talon requires Falcosidekick to be running (it is started automatically whenever at least one destination is configured). The validator rejects `talon.enabled: true` without a `rules` reference.

## Rules Format

Talon rules are supplied as a YAML string in a user-managed ConfigMap. The format follows the [Falco Talon rules specification](https://docs.falco-talon.org/docs/rules/):

```yaml
- rule: Kill Pod on Shell Spawned
  match:
    rules:
      - Terminal Shell in container
  actions:
    - action: Terminate the pod
      actionner: kubernetes:terminate
```

Key points:
- `match.rules` lists the Falco rule names that trigger this response
- `actions[].action` is a human-readable name (arbitrary string)
- `actions[].actionner` is the Talon actionner in `category:name` format (e.g. `kubernetes:terminate`)

Available actionners include `kubernetes:terminate`, `kubernetes:label`, `kubernetes:networkpolicy`, `kubernetes:exec`, and others. See `docker run --rm falcosecurity/falco-talon:<version> actionners list` for the full list.

## Falco Detection Rule

For Talon to respond, Falco must first detect the event. When writing custom Falco rules intended to trigger Talon actions, use ancestor process checks to handle cases where the shell is not a direct child of the process of interest:

```yaml
- rule: Shell Spawned by Node.js Process
  condition: >
    spawned_process
    and proc.name in (shell_binaries)
    and (proc.pname startswith "node"
         or proc.aname[2] startswith "node"
         or proc.aname[3] startswith "node")
  output: >
    Shell spawned by Node.js (shell=%proc.name parent=%proc.pname
    aname2=%proc.aname[2] cmdline=%proc.cmdline container_id=%container.id)
  priority: WARNING
```

The `proc.aname[N]` fields walk up the process ancestry, which is necessary because `exec()` in many runtimes spawns an intermediate `sh -c` before the actual shell.

## Networking

The Talon pod requires the following Gardener network policy labels:

```yaml
networking.gardener.cloud/to-apiserver: "allowed"   # leader election + pod actions
networking.gardener.cloud/to-dns: "allowed"          # DNS resolution
networking.gardener.cloud/from-falcosidekick: "allowed"  # receive events
```

## RBAC

The `gardener-talon` ClusterRole grants:
- `pods`: get, list, watch, delete
- `pods/exec`: create
- `namespaces`: get, list, watch, patch, update
- `nodes`: get, list, watch, patch, update
- `networking.k8s.io/networkpolicies`: get, list, watch, create, delete
- `coordination.k8s.io/leases`: get, list, watch, create, update, patch, delete (leader election)

## Open Research Items

### mTLS between Falcosidekick and Talon

Currently the Falcosidekick→Talon connection is plain HTTP. Falcosidekick supports mTLS via its `webhook.mutualtls` option and reads client certs from a configurable path. Talon's HTTP server is started in `internal/nats/nats.go` and `cmd/server.go` — it needs to be verified whether the version in use supports `tls_server_cert` / `tls_server_key` config keys, or whether a newer version does. If Talon can serve TLS, the existing cert generation in `pkg/secrets/certs.go` already produces a server cert and CA; a client cert for Falcosidekick would also need to be generated and mounted. This would close the plaintext gap on the intra-cluster leg.

### CRI-based container termination

Today `kubernetes:terminate` deletes the pod via the Kubernetes API, which triggers a graceful shutdown (SIGTERM + grace period). An alternative is to terminate the container directly at the CRI level (e.g. `crictl stop`), which is faster and bypasses the grace period. Research needed: whether Talon has or could gain a CRI actionner, what host access it would require (the CRI socket is on the node, not accessible from a Deployment pod), and whether a DaemonSet-based Talon sidecar or a privileged init container would be needed to expose that capability.

### Direct event reception from Falco (bypassing Falcosidekick)

Currently Falco sends events to Falcosidekick, which then forwards to Talon. Falco supports `http_output` to a single endpoint. Research needed: whether Talon's HTTP server can consume the raw Falco `http_output` payload format directly (Falco sends a different JSON schema than Falcosidekick's forwarded format), or whether a future Falco version / plugin could publish to multiple targets. If direct delivery were possible it would remove the Falcosidekick dependency for Talon-only deployments and reduce latency.

- **No TLS**: This version of Talon does not support server-side TLS. Falcosidekick communicates with Talon over plain HTTP within the cluster.
- **Single webhook slot**: Falcosidekick supports only one `webhook` output. When Talon is enabled it occupies that slot, making it mutually exclusive with `custom` and `central` destinations.
- **Rules must be supplied by user**: No default rules are shipped. The user must provide a rules ConfigMap.

# kollektor

**Forensic evidence collection for Kubernetes.** One binary snapshots a whole
cluster (API objects, container logs, and host-level evidence from every
node, plus a short live eBPF trace) into a single hash-verified archive. You
can investigate that archive offline, or replay it into another cluster to
reproduce the setup.

It is built for incident response: you suspect a cluster is compromised and
want to capture its state *now*, in one step, with a record of what was
collected, what could not be, and what kollektor itself changed.

```sh
kollektor collect --context prod -o case-042.tar.zst   # collect everything
kollektor inspect case-042.tar.zst                     # verify integrity + summary
kollektor extract case-042.tar.zst ./case-042          # verify, then unpack
kollektor replay  --kind case-042 case-042.tar.zst     # reproduce in a fresh kind cluster
```

## How it compares

| Tool | What it is | Difference from kollektor |
|---|---|---|
| `oc adm must-gather` | OpenShift's support-bundle tool: runs gather images in pods, copies resources/logs/diagnostics to a local directory | Closest in mechanics (helper pods on the cluster, results streamed back). must-gather is OpenShift-only and aimed at troubleshooting for support. kollektor targets any Kubernetes, and is aimed at evidence: per-file hashes, chain-of-custody footprint, secret redaction, and replay |
| `kubectl cluster-info dump` | dumps a fixed set of core resources and pod logs | API side only, fixed resource list (no CRDs/RBAC/custom resources), no node data |
| Tracee, Tetragon, Falco | long-running eBPF runtime security agents: continuous tracing of many event types, detection rules | kollektor is not a runtime monitor. Its eBPF part is a single exec probe that runs for a short window during collection. Use one of those for continuous detection; use kollektor to capture a snapshot after something happened |
| UAC, Velociraptor | host forensic triage collectors | They collect from one host and know nothing about Kubernetes. kollektor collects every node through the cluster and maps processes, sockets and traces to pods |

## What gets collected

| Path in archive | Content |
|---|---|
| `manifest.json` | who/when/where (OS user, host, kube identity, context, server version, tool version), SHA-256 + size of every file, and every error hit during collection |
| `cluster/version.json`, `cluster/api-resources.json` | server version and full API discovery |
| `cluster/<namespace>/<resource>[.<group>]/<name>.yaml` | every object of every listable resource, CRDs and custom resources included, stored exactly as the API served it (`managedFields` kept, which shows who changed what). Cluster-scoped objects are under `_cluster/`. |
| `cluster/container-index.json` | container ID → namespace/pod/container/node/image digest. Use it to join node evidence (processes, traces) to pods |
| `logs/<namespace>/<pod>/<container>[.previous].log` | logs of every started container (with timestamps), plus the previous instance's log for restarted containers |
| `nodes/<node>/manifest.json` | the node's own manifest (hashes computed on the node; re-checked on arrival) |
| `nodes/<node>/processes.json` | every process: pid/ppid, uids, cmdline, exe path + SHA-256 (hashed via `/proc/<pid>/exe`, so it works for deleted binaries, flagged `exeDeleted`), cwd, start time, capabilities, seccomp, namespaces, `LD_PRELOAD`, container ID |
| `nodes/<node>/network/sockets.json` | TCP/UDP/raw sockets in **every** network namespace (host and each pod), with owning PIDs |
| `nodes/<node>/network/*`, `system/*` | routes, ARP, interfaces, conntrack; kernel version/cmdline, loaded modules, mounts, taint, BPF/kptr sysctls |
| `nodes/<node>/host/...` | OS identity, accounts, sudoers, `ld.so.preload`, cron, systemd units, sshd config + `authorized_keys`, shell histories, kubelet/containerd/CNI config, static pod manifests, kubeconfigs, auth/syslog/audit logs (large logs: last 64 MiB). `host/symlinks.json` records link targets |
| `nodes/<node>/trace/exec.ndjson` | eBPF capture of every `execve` during `--trace-duration`: kernel timestamp, pid/tid/uid, comm, cgroup, plus cmdline/exe/ppid/container ID read at event time |
| `nodes/<node>/collector.log` | the node collector's own log |

**Secrets** are redacted by default. Each value is replaced with `""`, and its
SHA-256 is recorded in the `kollektor.io/data-sha256` annotation, so you can
still compare secrets across objects and collections. The
`last-applied-configuration` annotation, which contains the plaintext values,
is removed. Use `--include-secrets` to store raw values.

On nodes, private keys (`*.key`), `/etc/shadow` and process environments are
skipped, and kubeconfig credentials (`client-key-data`, `token`, ...) are
replaced with SHA-256 hashes. `--include-secrets` collects them all.

**Gaps are documented, not hidden.** Forbidden resources, unreachable
aggregated APIs, and logs the kubelet has already rotated away are listed
under `errors` in the manifest, and `inspect` prints them.

### Node collection and footprint

After the API and logs are collected, kollektor creates a namespace
(`--node-namespace`, default `kollektor`) and one short-lived pod per node:
privileged, `hostPID`, node root mounted **read-only** at `/host`, scheduled
directly with `nodeName` (so cordoned/tainted nodes work too). By default it
**uploads its own binary** into a `busybox` pod through `exec`, so no
registry or published image is needed. Use `--image` for a kollektor image
instead (required when your workstation isn't linux on the node's CPU
architecture, or for air-gapped clusters; `--helper-image` swaps busybox).

The pods and namespace are deleted afterwards, even on Ctrl-C. Every change
kollektor makes to the cluster is listed with timestamps under
`metadata.footprint` in the manifest, for chain of custody. `--nodes none`
collects API state only; `--nodes a,b` limits to specific nodes;
`--trace-duration 0` skips eBPF.

eBPF tracing needs Linux ≥ 5.8 and real kernel privileges. In clusters where
"privileged" isn't real (e.g. kind on rootless podman/docker, gVisor), the
trace fails and the failure is recorded; everything else is still collected.

### Integrity

`manifest.json` is the last entry of the archive and lists the hash of every
other file. `inspect` and `extract` re-hash everything and fail if anything is
missing, altered or unlisted. The archive is written with mode `0400`.

> Next steps: store the archive's own SHA-256 in your case notes, and sign the
> manifest (planned).

## How it works

```
 workstation                                   cluster
 ───────────                                   ───────
 kollektor collect
  1. API ───────── discovery + list every resource ──▶ kube-apiserver
  2. logs ──────── pods/log (current + previous) ────▶ kubelets
  3. nodes:
     create ns + 1 pod per node ─────────────────────▶ busybox, privileged, hostPID,
                                                      / and /sys/fs/cgroup mounted ro
     exec: stdin = this binary ──────────────────────▶ cat > /tmp/kollektor
                                                      kollektor node  ─┐ host files, /proc,
     stdout ◀─────────── node archive (tar.zst) ──────────────────────┘ sockets, eBPF trace
     verify vs node manifest, import as nodes/<node>/
     delete pods + ns (also on Ctrl-C)
  4. write manifest.json (hashes, errors, footprint) → case.tar.zst (mode 0400)
```

**API collection.** kollektor asks the API server which resource types exist
(`ServerPreferredResources`), so it picks up CRDs and custom resources
without a hard-coded list. It then lists each type with the dynamic client,
paginated and in parallel, and writes every object as YAML. Forbidden types
and unreachable aggregated APIs become entries in the manifest's `errors`.
Secrets are redacted before they are written. The identity used is recorded
via `SelfSubjectReview`.

**Archive format.** A zstd-compressed tar stream. Each file is hashed
(SHA-256) while it is written; `manifest.json` is written last and lists every
file, so one streaming pass both reads and verifies an archive. Logs are
spooled to a temp file first because the tar header needs the size up front.

**Getting onto the nodes without an image.** The node collector is the same
binary, run as a hidden `kollektor node` command. kollektor starts a
`busybox` pod on each node (`nodeName` set, so the scheduler, cordons and
taints don't block it) and execs `sh -c 'cat > /tmp/kollektor && exec
/tmp/kollektor node …'`, streaming its own executable over the exec's stdin.
This only works from a static linux binary on the nodes' architecture, which
kollektor checks (ELF without an interpreter, `GOARCH` vs the node's
`nodeInfo`); otherwise `--image` runs a prebuilt image instead. The node
writes its own archive with its own manifest to stdout; the workstation
re-hashes every file on arrival, so corruption in transit is detected.

**Node evidence.** With `hostPID`, the pod's `/proc` shows every process on
the node. For each process kollektor reads `stat`, `status`, `cmdline`,
`exe`, `cwd`, `ns/*` and `cgroup`, and hashes the binary through
`/proc/<pid>/exe` (this works even when the file was deleted or lives inside
a container image). The 64-hex container ID in the cgroup path links a
process to `cluster/container-index.json`, and from there to its pod.
Sockets are read from `/proc/<pid>/net/{tcp,udp,raw}[6]` once per network
namespace, so connections inside pods are included, and socket inodes are
matched to the `/proc/<pid>/fd/*` links that own them. Host files are read
through the read-only `/` mount, resolving absolute symlinks against the
node root rather than the pod's filesystem.

**The eBPF trace.** `bpf/exec.c` is a ~50-line program attached to the
`sched_process_exec` raw tracepoint (no tracefs needed). It only uses BPF
helpers (pid/tgid, uid, comm, `bpf_ktime_get_ns`,
`bpf_get_current_cgroup_id`), so it needs no kernel headers or CO-RE, and
sends each event through a ring buffer. It is compiled with clang, embedded
in the Go binary by cilium/ebpf's `bpf2go`, and loaded by the cilium/ebpf
library (no libbpf/cgo). Userspace converts the kernel's monotonic
timestamps to wall-clock time, and adds the cmdline, exe and parent from
`/proc`. That read loses the race for very short-lived commands, so events
are also attributed by **cgroup ID**: on cgroup v2 a cgroup's ID is the inode
of its directory, so walking the host's cgroupfs gives
inode → container ID, which still works after the process has exited.

**Replay.** Objects are read back from `cluster/`, filtered (see below),
stripped of cluster-specific fields, sorted into dependency order, and
applied with server-side apply through a RESTMapper that is refreshed once
the CRDs are established.

## Replay

`replay` reads `cluster/` from the archive and applies it with server-side
apply, in dependency order: namespaces and CRDs (waiting until they are
established), then RBAC and config, then workloads, custom resources, and
finally admission webhooks.

It removes server-populated and cluster-specific fields (UIDs,
resourceVersion, status, managedFields, owner references, cluster IPs, node
names, PV bindings, Job selectors). It skips:

- objects created by controllers (Pods of a ReplicaSet, ReplicaSets of a Deployment, ...), since their owners recreate them
- control-plane-managed kinds: Events, Nodes, Leases, Endpoints/EndpointSlices, APIServices, FlowSchemas, ...
- system namespaces and built-in RBAC/priority classes (`--include-system` to keep them)
- admission webhooks and policies (`--include-webhooks`), because a webhook whose backend isn't running would block the replay

```sh
kollektor replay --context staging case.tar.zst      # into an existing cluster
kollektor replay --kind repro case.tar.zst           # create kind cluster "repro" (kubeconfig written next to the archive)
kollektor replay --dry-run --context staging case.tar.zst
kollektor replay --out ./manifests case.tar.zst      # just write ordered YAML for kubectl apply
```

Redacted secrets are replayed with empty values. Workloads that need them
will start but may misbehave until you fill them in.

## Roadmap

- More eBPF probes: TCP connect/accept, DNS, file opens under sensitive paths,
  privilege changes, module loads. Read argv and parent in-kernel (CO-RE) so
  very short-lived processes are fully attributed.
- Container runtime state (images, mounts, overlay diffs of running containers).
- Signed manifests, `inspect` queries (timeline, RBAC "who can").

## Development

```
cmd/kollektor/         CLI (collect, inspect, extract, replay)
internal/archive/      tar.zst writer/reader, manifest, verification
internal/collect/      API discovery + listing, secret redaction, logs, node pods
internal/node/         node-side collector (`kollektor node`, runs in the pod)
internal/replay/       plan (filter/sanitize/order) and apply
internal/k8s/          kubeconfig loading
internal/probes/       eBPF probes with generated bpf2go bindings
bpf/                   eBPF C sources
```

```sh
make build test lint
make generate   # after editing bpf/*.c (uses clang, or a builder container if missing)
```

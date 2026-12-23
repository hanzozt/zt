# ZT

Hanzo ZT is the zero-trust overlay: one Go binary (`zt`) and one image that runs
the controller, the edge router, or both in one process. Module
`github.com/hanzozt/zt/v2`; a fork of OpenZiti.

## How it runs on the LAN cluster

- ZT runs inside `hanzoai/edge`: DaemonSet `hanzo/edge`, one pod per node.
  Edge's `pkg/edge/zt.go` calls `run.Controller` with `ZT_EDGE_CONFIG` set, so
  the edge router runs in-process always and the controller only while this
  node holds the Quasar lease. Edge pins this module in its `go.mod`; a ZT fix
  ships as an edge release.
- Leader election: `controller/quasarha`. The lease is
  `/hanzo/ha/zt/controller` in hanzod (`HA_ENDPOINTS`, `zap+pq://<host>:9182`).
  The leader pushes a BoltDB snapshot to hanzod over pure-PQ ZAP; a node that
  wins the lease restores that snapshot before it boots the controller.
- Leader health: before each renew the leader sends
  `GET /edge/client/v1/version` to its own edge API on `127.0.0.1:1280` over
  ML-KEM-1024 TLS 1.3, verifying the server against
  `$ZT_HOME/pki/hanzo-pq-ca.crt` for `ZT_CTRL_ADVERTISED_ADDRESS`; anything but
  200 counts as down (`zt/run/health.go`). Down for half a lease TTL, after a
  TTL of grace from DB ready: the leader flushes a final snapshot (bounded by
  3x the RPC timeout), cancels the controller, releases the lease, and waits a
  TTL before it competes again. If the controller has not returned a quarter
  TTL after it was cancelled, the process exits, so a demoted controller never
  serves next to the new leader.
- The lease `addr` is `HA_NODE_ADDR`, the leader pod's `$(POD_IP):1280`.
- Router config `ZT_EDGE_CONFIG` and router identity live in
  `~/local-prod/zt-edge-data` on each node; the controller home `ZT_HOME` is
  `~/local-prod/zt-data`.

## Controller listeners

The controller's `ctrl.yaml` is written once, at first boot, with one web
listener (`client-management`) that serves every API. Every boot then converges
what the environment adds to it:

- `ZT_CTRL_EDGE_ALT_ADVERTISED_ADDRESS`: more names, comma-separated, put on the
  server certificate (`zt/run/certnames`: same key, same CA, new serial).
- `ZT_CTRL_EDGE_CLIENT_PORT`: a second listener, `client`, on that port at the
  first of those names. It serves `edge-client` and `edge-oidc` alone
  (`zt/run/listener`): what an identity signs in with, since current SDKs
  authenticate against the OIDC provider. The management and fabric APIs stay on
  the first listener. It exists for clients
  that sign in with a certificate and so cannot cross a TLS-terminating proxy:
  they reach this name with the proxy out of the path, and the management API
  never is on it.

Neither variable set, nothing changes.

## Rules

- One bind-point factory: the controller package registers it in `init`. The
  router never touches `xweb.BindPointListenerFactoryRegistry`; a second
  factory makes xweb bind every point twice and `Server.Start` panics (the 1.7.12
  outage). `TestOneBindPointFactory` checks the linked registry holds one entry
  and that `controller/controller.go` is the only source that writes it.
- Link (`:10080`) and control (`:6262`) handshakes trust the TLS leaf only
  (`xlink_transport` verify, `handler_ctrl` connect, `handler_link` bind's
  `VerifyRouter` request, `network.VerifyRouter`, and the raft mesh
  `checkCerts`). Any other certificate the peer sends is an untrusted
  intermediate. Stored router fingerprints are sha1 of the router's client
  leaf.
- Transports: `tls` only. Link advertise addresses that are not `tls:` fail
  config load.
- External JWTs: ML-DSA-65 only (`extJwtValidMethods`).
- Cloud and IAM never depend on ZT to boot: their SQL, KV and IAM addresses are
  cluster names, never `*.zt`.
- A host identity never dials and a dial identity never hosts.

## Gap: current vs target

| Area | Target | Current |
|------|--------|---------|
| TLS key exchange | ML-KEM-1024 only, TLS 1.3 | Web `:1280` is ML-KEM-1024 only. Router identity (edge `:3022`, link `:10080`) is wrapped with `WrapIdentityWithHybridPQInterop`, which also accepts `X25519MLKEM768`. `zt/tunnel/iam.go` offers only `X25519MLKEM768`. |
| Certificates | ML-DSA-65 root, intermediate, controller, routers, identities | Root CA, intermediate, controller server cert: RSA. Router certs: RSA-4096 (dgx, van) and EC P-256 (evo). Only the edge API alt cert (`zt-api-pq.crt`) and the hanzod ZAP CA are ML-DSA-65. Router and SDK enrollment offer only EC/RSA; `SignCsr` signs any key type; OIDC key code has no ML-DSA case. |
| End-to-end payload | ML-KEM-1024 | `secretstream/kx` is X25519. |
| JWT | ML-DSA-65 only | External JWTs: fixed in 1.7.14. ZT's own session tokens are RS256 with the RSA controller key; router-side verification sets no algorithm list. JWKS is fetched with default (classical-capable) TLS. |
| Transports | TLS only | `zt` and `hanzo-zt` register `tls` only; DTLS link branches deleted. Edge (`pkg/edge/zt.go`) still registers dtls, tcp, udp, ws, wss, transwarp, transwarptls. Live configs use `tls:` only. |
| Control protocol | ZAP | channel/v4 framing with protobuf bodies, ctrl↔router and router↔router. No gRPC or ttrpc. Replacing it is a protocol rewrite. |
| hanzod coordination | ZAP | Lease API is JSON over plain HTTP on loopback `:3690`; snapshots are JSON in ZAP frames over pure-PQ TLS (`zap_client.go`). |
| Identity | Every identity is an IAM principal; short-lived IAM-issued ML-DSA-65 certs; host ≠ dialer | Clients authenticate with IAM ext-jwt (an IAM principal). Certs are ZT-issued, year-long, classical. `hanzo/z` (user 2d4d67ab…) hosts `git.hanzo` and `ssh.hanzo` from a user unit on dgx while the same user also dials. |
| HA | Any 2 of 5 nodes fail; no lease holder can stall the mesh | One active controller; lease in hanzod's crash-fault majority over 3 voters (dgx, evo, van), so 1 of 3 may fail; ra and isis are not voters. Snapshot replication every 30 s, so a crash can lose up to 30 s of controller writes. A leader whose edge API stops answering hands off; one that crashes is replaced after lease TTL (30 s). |
| Leader routing | Lease holder | Lease `addr` is the leader pod's `$(POD_IP):1280`. Routers dial `tls:zt-api.hanzo.ai:6262`, which CoreDNS rewrites to a Service; nothing routes from the lease addr yet. |
| Readiness | A bad version fails readiness | Edge DaemonSet readiness covers the ingress, not the ZT controller or router. |
| Rollout | Universe → CD, digest-pinned | ZT ships inside `hanzoai/edge`; universe still declares the retired `zt` DaemonSet in `zt-k3s.yaml` and `fleet-quasar-ha-k3s.yaml`. |
| Router config | Declared | `edge.yaml` and identities are hand-placed per node; evo's lacks `endpoints.yml` and holds the old classical identity of the deleted `zt-edge-evo` Deployment. |
| Bootstrap | ZT never on cloud/IAM boot path | Holds today by config (cloud env has no `.zt` host); nothing enforces it. |
| Cluster control plane | Strict PQ, below ZT | k3s `:6443` and flannel vxlan (`:8472/udp`) run on the LAN behind nftables, by decision (ZT is an L4 overlay, and kubelet-over-ZT would put ZT on the k3s boot path while the controller runs in k3s). k3s TLS uses classical certificates and Go's default hybrid `X25519MLKEM768`, so it is not strict PQ. hanzod Quasar `:2380` is plain TCP until the PQ mTLS mesh ships; `:9182` has no host firewall rule. |
| Names | hanzo-dns resolves `*.zt` | `*.zt` resolves only inside `zt tunnel` (intercept); CoreDNS `coredns-custom` rewrites `edge*.zt.hanzo.ai` and `zt-api.hanzo.ai`; no hanzo-dns zone for `.zt`. |
| On chain | Per HIPs | No HIP specifies on-chain ZT identity, policy or revocation. Proposal: HIP-1492 (draft). |

## Ordered PQ migration

1. Every dialer offers ML-KEM-1024: sdk-golang enroll/tunnel, kubelet probes
   (move to router health), Cloudflare cannot (zt-api must be DNS-only or reached
   over ZT).
2. Servers strict: drop the hybrid opt-out and `HybridPQInteropCurves`; wrap the
   per-listener web identity with `pqtls.EnforceStrictPQ`.
3. ML-DSA-65 enrollment for routers and identities; `SignCsr` and both
   connect handlers refuse non-ML-DSA-65 keys; OIDC key handles ML-DSA.
4. Re-root: new ML-DSA-65 root and intermediate, re-enroll routers one node at
   a time, then identities.
5. ML-KEM-1024 end-to-end key exchange replacing `secretstream/kx`.
6. ZAP control protocol replacing channel/v4 protobuf bodies.

## Build and test

Builds and tests run on evo (`nice -n19 ionice -c3`), Go 1.27:

```bash
GOTOOLCHAIN=go1.27.1 go vet ./...
GOTOOLCHAIN=go1.27.1 go test -count=1 ./...
```

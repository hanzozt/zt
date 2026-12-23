# ZT

Hanzo ZT is the zero-trust overlay: one Go binary (`zt`) and one image that runs
the controller, the edge router, or both in one process. Module
`github.com/hanzozt/zt/v2`; a fork of OpenZiti.

## How it runs on the LAN cluster

- DaemonSet `hanzo/zt`, one pod per node (dgx, evo, van), host network.
  `zt controller` with `ZT_EDGE_CONFIG` set runs the edge router in-process,
  always, and the controller only while this node holds the Quasar lease.
- Leader election: `controller/quasarha`. The lease is
  `/hanzo/ha/zt/controller` in hanzod (`HA_ENDPOINTS`, HTTP `:3690`). The leader
  pushes a BoltDB snapshot to hanzod over pure-PQ ZAP (`:9182`); a node that wins
  the lease restores that snapshot before it boots the controller. A leader
  whose controller stops accepting on loopback `:1280` (edge API) or `:6262`
  (control plane) for half a lease TTL gives the lease up and waits a TTL before
  it competes again.
- The lease `addr` must be the leader's reachable `host:6262`
  (`HA_NODE_ADDR`); hanzo-ingress routes to the lease holder from it, the same
  way it routes `sql-ha` and `kv-ha`.
- Router config `ZT_EDGE_CONFIG` and router identity live in
  `~/local-prod/zt-edge-data` on each node; the controller home is
  `~/local-prod/zt-data`.
- The image is built through the build door (`POST https://api.hanzo.ai/v1/build`,
  `image: oci.hanzo.ai/hanzoai/zt:<bare version>`, so the binary reports that
  version) from a Factory commit; universe pins the returned digest.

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
  outage). `TestOneBindPointFactory` pins it.
- Link (`:10080`) and control (`:6262`) handshakes trust the TLS leaf only. Any
  other certificate the peer sends is an untrusted intermediate.
- External JWTs: ML-DSA-65 only (`extJwtValidMethods`).
- Cloud and IAM never depend on ZT to boot: their SQL, KV and IAM addresses are
  cluster names, never `*.zt`.
- A host identity never dials and a dial identity never hosts.

## Gap: current vs target (2026-12-21)

| Area | Target | Current |
|------|--------|---------|
| TLS key exchange | ML-KEM-1024 only, TLS 1.3 | `pqtls.DefaultCurves` is MLKEM1024, but router edge `:3022` and link `:10080` use the hybrid opt-out (`X25519MLKEM768`, commit 8e4a9cbb); web `:1280` with a per-listener `identity:` block skips the wrapper and accepts X25519, P-256 and TLS 1.2. Dialers (sdk-golang enroll and tunnel IAM calls) set no curves. |
| Certificates | ML-DSA-65 root, intermediate, controller, routers, identities | Root CA, intermediate, controller server cert: RSA. Router certs: RSA-4096 (dgx, van) and EC P-256 (evo). Only the edge API alt cert (`zt-api-pq.crt`) and the hanzod ZAP CA are ML-DSA-65. Router and SDK enrollment offer only EC/RSA; `SignCsr` signs any key type; OIDC key code has no ML-DSA case. |
| End-to-end payload | ML-KEM-1024 | `secretstream/kx` is X25519. |
| JWT | ML-DSA-65 only | External JWTs: fixed in 1.7.14. ZT's own session tokens are RS256 with the RSA controller key; router-side verification sets no algorithm list. JWKS is fetched with default (classical-capable) TLS. |
| Transports | TLS only | `tls`, `tcp`, `udp`, `ws`, `wss`, `transwarp`, `transwarptls` parsers registered; DTLS removed in 1.7.14. Live configs use `tls:` only. |
| Control protocol | ZAP | channel/v4 framing with protobuf bodies, ctrl↔router and router↔router. No gRPC or ttrpc. Replacing it is a protocol rewrite. |
| hanzod coordination | ZAP | Lease API is JSON over plain HTTP on loopback `:3690`; snapshots are JSON in ZAP frames over pure-PQ TLS (`zap_client.go`). |
| Identity | Every identity is an IAM principal; short-lived IAM-issued ML-DSA-65 certs; host ≠ dialer | Clients authenticate with IAM ext-jwt (an IAM principal). Certs are ZT-issued, year-long, classical. `hanzo/z` (user 2d4d67ab…) hosts `git.hanzo` and `ssh.hanzo` from a user unit on dgx while the same user also dials. |
| HA | Any 2 of 5 nodes fail; no lease holder can stall the mesh | One active controller; lease in hanzod's crash-fault majority over 3 voters (dgx, evo, van), so 1 of 3 may fail; ra and isis are not voters. Snapshot replication every 30 s, so a crash can lose up to 30 s of controller writes. A hung leader now hands off (1.7.14); a crashed one is replaced after lease TTL (30 s). |
| Leader routing | Lease holder via hanzo-ingress | `zt-ha` Service selects all zt pods and relies on readiness = "is leader". Lease `addr` is `zt-api.hanzo.ai`, so ingress cannot route from it. |
| Readiness | A bad version fails readiness | Readiness is the controller API, so standbys are always 0/1 and readiness cannot tell a broken standby from a healthy one; `updateStrategy: OnDelete` and hand-run `kubectl` rollouts. |
| Rollout | Universe → CD, digest-pinned | Live DaemonSet (1.7.13, unified) was applied by hand. Universe declares 1.7.8 with two containers in `deploy/k3s-cloud/zt-k3s.yaml` and again in `fleet-quasar-ha-k3s.yaml`. |
| Router config | Declared | `edge.yaml` and identities are hand-placed per node; evo's lacks `endpoints.yml` and holds the old classical identity of the deleted `zt-edge-evo` Deployment. |
| Bootstrap | ZT never on cloud/IAM boot path | Holds today by config (cloud env has no `.zt` host); nothing enforces it. |
| Names | hanzo-dns resolves `*.zt` | `*.zt` resolves only inside `zt tunnel` (intercept); CoreDNS `coredns-custom` rewrites `edge*.zt.hanzo.ai` and `zt-api.hanzo.ai`; no hanzo-dns zone for `.zt`. |
| On chain | Per HIPs | No HIP specifies on-chain ZT identity, policy or revocation. Proposal: HIP-1476 (draft). |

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

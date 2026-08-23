<p align="center"><img src="ui/static/logo-animated.svg" alt="Le Squat — le videur // on the list?" width="640"></p>

# Le Videur

**The bouncer of a home network: SSO-gated, time-boxed, audited firewall
openings.** A person logs in and asks for a door — *Moonlight to the arcade
for tonight*, *ssh from this hotel for two hours*, *the Minecraft port for my
friend* — and gets a **lease**: their source address, the target, the ports,
an expiry, a reason. Extend it (within policy), close it, re-bind it when
the phone changes network. Everything expires; everything is logged.

[La Loge](https://github.com/tomblancdev/la-loge) does this for a house
Wi-Fi (a code = a person, an expiry, a revoke). Le Videur generalises it to
any port, protocol and firewall. Its first client is
[L'Arcade](https://github.com/tomblancdev/arcade): a friend logging into the
play page gets a lease on the doorman's Sunshine relay, nothing else.

```
a person ──https──▶ reverse proxy (forward-auth: who, which groups?) ──▶ le videur ──▶ backends
                                                                           │           OPNsense alias (alias-util API)
a client app ──bearer token──▶ (the arcade: lease on login, extend)       │           Proxmox firewall ipset (one forced ssh command)
                                                                           │           Linux nft set · a cloud security group, later
                                                                           └── /data/videur.db  (leases — the truth; re-applied at start)
```

## The two objects

A **policy** (data, admin-defined — see
[`policies.example.yaml`](policies.example.yaml)): per group, the allowed
targets × ports, the maximum duration, the extensions per day, the backends
that carry it, and whether a request needs an **approval** (a button on the
admin's phone through ntfy) or is in-policy by itself.

A **lease** (state): subject · group · source address · target · ports ·
opened · expires · extensions · state · why · the per-backend result.

```json
{ "id": 231, "subject": "alice", "group": "players",
  "source": "82.64.12.34/32", "target": "arcade_host",
  "ports": ["47984-47990/tcp", "47998-48000/udp"],
  "opened": "2026-09-12T20:45:02+02:00", "expires": "2026-09-13T04:45:02+02:00",
  "extensions": 0, "state": "active", "why": "play page login",
  "backends": { "opnsense:players_active": "ok", "pve-ipset:arcade/players": "ok" } }
```

States: `requested → active | pending → active | denied`, `active → closed
| expired`. Verbs: **open**, **extend**, **close**, **re-bind** (the
requester's current address replaces the lease's).

## Guardrails, written into the product

- **Fail closed.** The lease store is the truth; live leases are re-applied
  at start; **a backstop purge per backend** removes anything older than the
  policy maximum even if the bouncer is dead. The lab's converge owns an
  alias's *existence*, never its contents.
- **Outer shell only.** A source-address lease opens the firewall; the
  inner lock stays the application's own auth (Sunshine pairing, ssh keys).
- **Scoped credentials.** An OPNsense API user with the alias privilege
  only; Proxmox through a forced ssh command, never a broad token.
- **Identity is the proxy's job.** `Remote-User` / `Remote-Groups` trusted
  from `auth.trusted_proxies` only; machines use bearer tokens.
- **Everything expires.** A lease never targets the management plane unless
  the policy says `admins`.

## Status

**v0.1 — the skeleton** (`/healthz`, `/metrics`, a placeholder page, CI →
GHCR): the image and the pin exist so the lab can carry the rows and the
vhost before the bouncer's own build session. Leases, policies, the
OPNsense and Proxmox backends, the approve bus and the UI are next.

## Run it

```sh
podman run --rm -p 8080:8080 ghcr.io/tomblancdev/videur:0.1.0
# http://localhost:8080 — /healthz, /metrics
```

`scratch` + one binary, uid 65532, read-only root. `VIDEUR_LISTEN` (default
`:8080`). Structured JSON logs on stdout. Reference unit:
[`deploy/quadlet/videur.container`](deploy/quadlet/videur.container).

## Develop

No toolchain on the host: `podman run --rm -v "$PWD":/src -w /src golang:1.24-alpine go test ./...`.
Tags `v*` build and push the image.

## License

MIT — Tom Blanc. The mark and the faces belong to the
[La Loge](https://github.com/tomblancdev/la-loge) family (Big Shoulders
Stencil + IBM Plex Mono, OFL, embedded).

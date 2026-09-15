<p align="center"><img src="ui/static/logo-animated.svg" alt="le videur — the bouncer" width="640"></p>

# Le Videur

**Time-boxed, audited firewall openings, behind an API.** An automation asks
for a **gate** — *game streaming to the media box for this laptop, ssh to the
build machine for this visitor, the Minecraft port for a friend* — and gets a
**lease**: a source address, an expiry, a reason. Everything expires;
everything is logged; nothing is opened that was not declared in advance.

It is a component, not an application. There is no self-service page here:
the "let me in" button belongs in whatever product a person is actually
using, and that product is a client. The only interface Le Videur ships is
the **administrator's console** — what is open, who opened it, and one button
to kill it.

```
an automation ──bearer token──▶ ┌─────────────┐ ──▶ OPNsense alias      (alias-util API)
                                │  le videur  │ ──▶ Proxmox ipset       (one forced ssh command)
an admin ──proxy forward-auth──▶ └──────┬──────┘ ──▶ nft set, a cloud SG — later
                                       │
                                 /data/leases.json — the truth, re-applied at start
```

## What it guarantees, and how

**A gate is the whitelist.** A client names a gate; it cannot name a host, a
port or a CIDR. Whatever is not declared cannot be asked for. That is a
stronger guarantee than any check applied after the fact.

**A set is a projection, never an accumulation.** Every pass computes what
should be open from the live leases and makes each firewall set match — which
means it *removes* what it did not put there. There is no additive code path,
so an entry cannot accumulate, be forgotten, or outlive its lease; an address
added by hand in a firewall GUI is gone at the next pass, counted in
`videur_unleased_entries_total` and said out loud in the log.

**The deny list guards the whitelist itself.** `never:` is not a defence
against clients — they cannot express anything but a gate name. It is the
guardrail against a gate *declared wrong*: one typo aiming a door at the
management network while every other ceiling works perfectly, just around the
wrong door. It is evaluated when the config loads and again on the concrete
address of every request, so a mistake has to survive both.

**Everything a gate opens has a way to close without us.** A Proxmox ipset
entry carries the lease's expiry in its own comment, so
[`videur-node purge`](deploy/proxmox/) on a timer removes what has run out
with no credential, no network and nothing to ask — the backstop that still
works when this program is dead. A path opens only when *every* layer allows
it, so one self-closing layer closes the path. A gate that names no such
backend is refused at load unless it says `deadman: none` on purpose.

**The credentials cannot express more than the job.** The OPNsense user needs
one privilege — and the obvious-looking one is the wrong one. *"Firewall:
Alias: Edit"* (`page-firewall-alias-edit`) grants the whole alias CRUD. The
one to use is **`page-diagnostics-tables`** — *"Diagnostics: PF Table IP
addresses"* — which matches `api/firewall/alias_util/*` and nothing else: it
can change what is inside an alias and cannot create one, delete one, redefine
one, or touch a rule. Add `page-diagnostics-arptable` if a gate uses
`require_binding`. Proxmox has no permission that
grants "this one ipset" — the narrowest token that can edit a cluster
firewall can edit all of it — so the restriction lives on the far side of the
key instead: a forced command, and a table on each node naming the sets it
will touch.

**A hardware binding is a claim, re-checked — not a rule.** Once a packet has
been routed, the client's MAC is gone; Proxmox firewall rules have no MAC
field at all. So `require_binding` verifies against a live neighbour table at
open and on every pass. The asymmetry is deliberate: a **contradiction**
(someone else now answers for that address) revokes the lease; **absence**
does not, because a device that has gone quiet for a few minutes has not done
anything wrong, and its lease expires on its own anyway.

**A public gate is a declared exception to one rule, not a looser gate.**
`never.wider_sources_than` bounds how broad a gate's sources may be, and a
door for visitors on the internet cannot meet it: its sources are the whole
address space the operator did not forbid. `public: true` exempts that gate's
`sources` from the width rule **and from nothing else** — the range rules
still refuse any overlap with `never.sources` (so a private or management
address stays unaskable, if the operator listed it), the target and the ports
are checked as ever, the ceiling holds, and **a lease on a public gate opens
exactly one address**: a request for a range is refused. `require_binding` is
refused on it at load, because a MAC means nothing across the internet.

## The two objects

A **gate** — what may be opened, declared by an administrator: the target,
the ports, the sources a subject may *ever* come from, the ceiling, and the
sets an address is written to for the path to actually open.

A **lease** — one opening: subject · who asked · source · expiry · reason ·
state. `active → closed | expired | revoked`. Verbs: **open**, **extend**
(within a ceiling measured from the lease's start, so small steps cannot walk
past a maximum), **close**.

See [`example/config.yaml`](example/config.yaml) for a complete, commented
configuration.

## API

`/openapi.json` is published by the thing that implements it.

```sh
# open
curl -sX POST https://videur.example/api/leases -H "Authorization: Bearer $TOKEN" \
  -d '{"gate":"media_room","source":"198.51.100.50","mac":"00:00:5E:00:53:AA","duration":"2h","why":"film night"}'

# extend · close · list
curl -sX POST   .../api/leases/$ID/extend -H "Authorization: Bearer $TOKEN" -d '{"duration":"1h"}'
curl -sX DELETE .../api/leases/$ID        -H "Authorization: Bearer $TOKEN"
curl -s         .../api/leases?state=active -H "Authorization: Bearer $TOKEN"
```

`GET /api/sets` (administrators) reads what the firewalls **actually** hold,
from the backends — the endpoint that lets you check the projection instead
of trusting it.

## Run it

```sh
podman run --rm -p 8080:8080 \
  -v ./example/config.yaml:/etc/videur/config.yaml:ro -v videur-data:/data \
  ghcr.io/tomblancdev/videur:0.2.4
```

`scratch` + one binary, uid 65532, read-only root, `/data` the only writable
path. `VIDEUR_CONFIG` (default `/etc/videur/config.yaml`), `VIDEUR_LISTEN`,
`VIDEUR_DATA_DIR`. Structured JSON logs on stdout, Prometheus text on
`/metrics`, `503` on `/healthz` whenever a pass could not reach a backend —
a bouncer that cannot keep the sets honest is degraded, not healthy with a
warning. Reference units: [`deploy/`](deploy/).

Identity is never this program's job: people arrive through a reverse proxy
doing forward-auth, believed only from `auth.trusted_proxies`; machines carry
one bearer token each, and the token's *name* is what the audit records.

## Develop

No toolchain on the host:

```sh
podman run --rm -v "$PWD":/src -w /src golang:1.24-alpine go test ./...
```

The whole engine — projection, expiry, revocation, refusals, restart,
degraded backends — is exercised against mock drivers, so CI runs every one
of those with no router and no hypervisor anywhere near it.

**This repo carries no environment.** Addresses, hostnames, domains, VLAN and
group names, and the house word belong to whoever runs it; the only thing
crossing between a deployment and this repo is a pinned image tag. The example
and the tests use the reserves the RFCs set aside for documentation —
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737),
`00:00:5E:00:53:xx` (RFC 7042), `example.com` (RFC 2606) — so nothing here
describes a network that could be anybody's. `sh tools/no-environment.sh`
enforces it and CI runs it first; the check names no house of its own, because
a denylist of somebody's hostnames would be that somebody's environment,
published here. The mark ships carrying the product's name — a house word
appears in it only because a config put it there.

## License

MIT — Tom Blanc. The mark and the faces belong to the
[La Loge](https://github.com/tomblancdev/la-loge) family (Big Shoulders
Stencil + IBM Plex Mono, OFL, embedded).

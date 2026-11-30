# ALITHIA Multica Fork Notes (`alithia-dev/multica`)

This fork tracks upstream [`multica-ai/multica`](https://github.com/multica-ai/multica) and carries **only a minimal patch series** for ALITHIA Group self-hosted deployments. Future upgrades rebase cleanly by keeping the service-principal commits below and consuming all core features, frontend builds, and CLI updates from stock upstream releases.

- **Governing upgrade tracker:** `ASI-3715` (*Upgrade Multica server fork to v0.13.0 for alithia-control-01*)
- **Operational runbook:** [`alithia-group/alithia-ops` — `runbooks/multica-alithia-fork.md`](https://github.com/alithia-group/alithia-ops/blob/main/runbooks/multica-alithia-fork.md)

---

## Why ALITHIA Forks Multica

1. **Control-plane service principals (`ASI-223`):** Scoped non-human API principals and token lifecycle endpoints/middleware not present in upstream `multica`.
2. **Polygres runtime (`ASI-3544`):** Self-hosted Postgres runs `alithia/multica-postgres-polygres:pg17-pgcontext0.3.0-pggraph1.1.0` via `docker-compose.polygres.yml` (`shm_size: 512m`) rather than stock Postgres.

Frontend (`ghcr.io/multica-ai/multica-web`) runs **unmodified stock upstream images**.

---

## Production Baseline & Commit Delta

The live NEXUS backend (`multica-backend:v0.9.0`, `/api/config` `commit: ed038883c6a76098ebf0f83c1285b40da6ea4e11`) was built from `/home/openclaw/multica-service-auth-build`, which adds **`5` commits (`14` files)** on top of upstream `v0.9.0` (`8cd8a2db978d532d8627c78cd29f05deab6c6f17`):

| SHA | Commit Subject | Keep on `v0.13.0+`? | Notes |
|---|---|---|---|
| `2f8245a94` | `feat(auth): add scoped control-plane service principals` | **KEEP** | Adds `server/migrations/157_service_principals.{up,down}.sql` + service-principal auth handlers |
| `b8dabb7c0` | `feat(auth): add service principal token lifecycle` | **KEEP** | Scoped token issuance/rotation/revocation (`ASI-223`) |
| `c6c870b47` | `fix(auth): harden service principal lifecycle` | **KEEP** | Security & lifecycle hardening (`ASI-223`) |
| `32d9adb3e` | `feat(cli): expose inbox triage commands (asi521, rebased onto v0.7.1)` | **DROP** | Superseded by upstream `multica v0.13.0` native `multica inbox` commands (`archive`, `count`, `list`, `read`, `snooze`, `unarchive`, `unread`, `unsnooze`) |
| `ed038883c` | `Avoid inbox helper collision with upstream CLI tests` | **DROP** | Upstream CLI test compatibility workaround only needed alongside `32d9adb3e` |

### Repo & Host Caveats

- **Authoritative live source vs. compose host directory:** On NEXUS, `/home/openclaw/multica` (`v0.2.23`, `3df95c84b`, dirty working tree) is a legacy checkout holding compose overrides (`docker-compose.selfhost.yml`, `docker-compose.polygres.yml`), whereas the running `v0.9.0` backend binary came from `/home/openclaw/multica-service-auth-build`.
- **GitHub `main` lag:** `alithia-dev/multica` `main` (`57bd2ce71`) predates the NEXUS `v0.9.0` build and still carries stale open PRs `#2`, `#3`, and `#4`; `ASI-3715` reconciles the live commits onto upstream `v0.13.0`.
- **Runtime settings to preserve:** Loopback/Tailscale-only bindings and `RATE_LIMIT_INVITATION_RECIPIENT_24H=20`.

---

## Migration Collision Warning (`157_service_principals` -> `472+`)

Upstream `multica-ai/multica v0.13.0` adds SQL migrations `157_agent_task_delivered_comments.{up,down}.sql` through `471_comment_deleted_at.{up,down}.sql`, colliding directly on **version `157`** with ALITHIA's `157_service_principals.{up,down}.sql`.

Before applying `v0.13.0` onto any rebased branch or restored NEXUS snapshot:

1. **Renumber** `157_service_principals.{up,down}.sql` above upstream's highest migration (e.g., **`472_service_principals.{up,down}.sql`** on `v0.13.0`).
2. **Idempotent DDL:** Guard `CREATE TABLE` / `CREATE INDEX` statements with `IF NOT EXISTS` so upgrading a restored `v0.9.0` DB does not fail on pre-existing service-principal tables.
3. **Reconcile applied `157` state during restore rehearsal:** Verify the database's migration tracking table so upstream `157_agent_task_delivered_comments..471_comment_deleted_at` are executed rather than skipped due to the historical `v0.9.0` `157_service_principals` entry.

---

## Quick Rebase Checklist (Target `v0.13.0+`)

```text
1. Start clean branch off upstream tag (e.g., multica-ai/multica v0.13.0)
2. Cherry-pick ONLY: 2f8245a94, b8dabb7c0, c6c870b47
3. Drop superseded ASI-521 CLI commits (32d9adb3e, ed038883c)
4. Move server/migrations/157_service_principals.{up,down}.sql -> 472+ with IF NOT EXISTS
5. Pair backend with stock ghcr.io/multica-ai/multica-web:v0.13.0
   and alithia/multica-postgres-polygres:pg17-pgcontext0.3.0-pggraph1.1.0 (shm_size: 512m)
6. Run backend tests + restore rehearsal against NEXUS snapshot before any production cutover
```

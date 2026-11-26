# Permify authorization POC (Go + Python, self-hosted)

This POC runs a self-hosted **Permify** (backed by **PostgreSQL**) and two sample
services that hand all of their authorization decisions to it:

| Service | Language | Talks to Permify via | Protects |
|---|---|---|---|
| `projects-service` | Go (`net/http`) | gRPC `:3478`, official `permify-go` SDK | organizations, projects |
| `billing-service`  | Python (FastAPI) | REST `:3476`, official `permify` PyPI SDK | invoices |

Both services share **one authorization model** (`permify/schema.perm`). It covers
three access-control styles:

* **RBAC**: org roles `admin`, `member`, `billing_manager`
* **ReBAC**: project `owner` / `editor` / `viewer`, and org admins inherit access to every project in their org
* **ABAC**: `project.is_public` (boolean attribute) and a rule on `invoice.amount` (billing managers may only pay invoices of 10,000 or less)

```
                 ┌──────────────────────┐        ┌────────────────────┐
  HTTP + user ──▶│ projects-service (Go)│──gRPC─▶│                    │
                 └──────────────────────┘        │  Permify v1.7.6    │──▶ PostgreSQL 16
                 ┌──────────────────────┐        │  (self-hosted)     │    (tuples, attributes,
  HTTP + user ──▶│ billing-service (Py) │──REST─▶│                    │     schema versions)
                 └──────────────────────┘        └────────────────────┘
                         ▲ every request: "can user X do P on entity Y?"
```

---

## 1. Prerequisites

* Docker with Docker Compose v2
* `make`, `curl`, `openssl`
* Optional, to run services outside Docker: Go ≥ 1.24, Python ≥ 3.10

## 2. Quick start (about 5 minutes)

```bash
make env        # writes .env with a random Postgres password and Permify API key
make validate   # unit-tests the schema with `permify validate` (no server needed)
make up         # postgres → permify → bootstrap (schema + seed) → both services
make test       # 33 end-to-end allow/deny assertions across both services
```

Seed data (`organization:acme`): **alice** = admin, **bob** = member,
**carol** = billing_manager. **dave** and **eve** start with no role.

Try it by hand (the `X-User-ID` header stands in for your real login):

```bash
# bob creates a project, dave can't see it until bob shares it
curl -s -XPOST localhost:8080/orgs/acme/projects -H 'X-User-ID: bob' -d '{"name":"Website"}'
curl -s localhost:8080/projects/<id> -H 'X-User-ID: dave'                      # 403
curl -s -XPOST localhost:8080/projects/<id>/share -H 'X-User-ID: bob' \
     -d '{"user_id":"dave","role":"viewer"}'
curl -s localhost:8080/projects/<id> -H 'X-User-ID: dave'                      # 200

# carol (billing manager) can pay small invoices but not large ones
curl -s -XPOST localhost:8000/orgs/acme/invoices -H 'X-User-ID: carol' \
     -H 'Content-Type: application/json' -d '{"amount":25000}'
curl -s -XPOST localhost:8000/invoices/<id>/pay -H 'X-User-ID: carol'           # 403
curl -s -XPOST localhost:8000/invoices/<id>/pay -H 'X-User-ID: alice'           # 200
```

FastAPI docs: http://localhost:8000/docs · Stop: `make down` · Wipe data: `make clean`

## 3. Repository layout

```
permify/
  schema.perm            authorization model, shared by all services
  schema-test.yaml       schema unit tests (make validate)
  config/config.yaml     Permify server config (secrets come from env vars)
go-service/
  internal/authz/        ← reusable Go client wrapper + HTTP middleware (copy this)
  internal/projects/     sample API protected by Permify
  cmd/server/            projects-service entrypoint
  cmd/bootstrap/         uploads schema + seeds demo data (one-shot job)
py-service/
  app/authz.py           ← reusable Python client wrapper (copy this)
  app/main.py            FastAPI app with a `require(...)` dependency
scripts/smoke-test.sh    end-to-end test
docker-compose.yml       postgres, permify, bootstrap, both services
```

## 4. How to plug Permify into your own services

The integration always comes down to two things:

1. **Check before acting.** Before you serve or change an object, ask Permify
   whether the user may do it. For lists, ask Permify which IDs the user may see.
2. **Write relationships when your data changes.** When someone creates an object,
   joins an org or shares something, write the matching tuple. When something is
   deleted, delete its tuples.

### Go

```go
az, _ := authz.New(authz.Config{
    Endpoint: os.Getenv("PERMIFY_GRPC_ENDPOINT"), // "permify:3478"
    APIKey:   os.Getenv("PERMIFY_API_KEY"),
})

// 1a. protect a route (middleware reads {id} from the path)
mux.HandleFunc("PATCH /projects/{id}", az.Require("project", "id", "edit", renameProject))

// 1b. or check inline
ok, err := az.Check(ctx, authz.Ref("project", id), "delete", userID)

// 1c. filter a list
ids, err := az.LookupResources(ctx, "project", "view", userID)

// 2. keep Permify in sync with your data
az.WriteRelationships(ctx,
    authz.Rel("project", p.ID, "org", "organization", orgID),
    authz.Rel("project", p.ID, "owner", "user", userID))
az.WriteBoolAttribute(ctx, authz.Ref("project", p.ID), "is_public", true)
az.DeleteEntity(ctx, authz.Ref("project", p.ID))
```

### Python (FastAPI)

```python
az = Authz.from_env()   # PERMIFY_HTTP_ENDPOINT, PERMIFY_API_KEY

@app.post("/invoices/{invoice_id}/pay")
def pay(invoice_id: str, user: str = Depends(require("invoice", "invoice_id", "pay"))): ...

ids = az.lookup("invoice", "view", user)                       # filter lists
az.write(relationships=[("invoice", inv_id, "org", "organization", org_id)],
         attributes=[("invoice", inv_id, "amount", 2500)])     # sync data
az.delete_entity("invoice", inv_id)
```

For Django or Flask, call `az.check(...)` from a decorator or middleware. The
`Authz` class has no FastAPI dependency.

### Changing the model

1. Edit `permify/schema.perm` and add cases to `permify/schema-test.yaml`.
2. `make validate`
3. `make bootstrap`. This uploads a new schema version, and services use the
   latest version automatically.

Adding relations, permissions or entities is safe. If you rename or remove a
relation, also clean up the tuples that used it.

## 5. Running services on your machine (for development)

```bash
make env
docker compose up -d postgres permify   # infra only
make go-deps                            # go mod tidy → writes go.sum (commit it)
make bootstrap-local                    # schema + seed
make go-run                             # :8080, in one terminal
make py-run                             # :8000, in another
make test
```

Locally, the services reach Permify on `localhost:3478` (gRPC) and
`localhost:3476` (REST).

## 6. From POC to production: checklist

| Area | POC | Production |
|---|---|---|
| End-user identity | trusts `X-User-ID` | verify your JWT/OIDC token in `Authenticate` / `current_user`, use the `sub` claim |
| Service → Permify auth | preshared key | keep the preshared key in a secret manager, or switch Permify to `authn.method: oidc` |
| Transport | plaintext inside the Docker network | enable `server.grpc.tls` / `server.http.tls` (or a mesh), set `UseTLS: true` in Go and an `https://` endpoint in Python |
| Network exposure | ports 3476/3478/5432 published | keep Permify and Postgres on a private network; only your services reach them |
| Consistency between DB and Permify | write to DB, then Permify, roll back on failure | use a transactional outbox (write the tuple change to an outbox table in the same DB transaction, then a worker pushes it to Permify), or read Permify's `snap_token` back for read-your-writes |
| Availability | 1 Permify container | Permify is stateless: run 2+ replicas behind a load balancer. Use managed Postgres (≥ 13.8) with backups. Point `database.reader.uri` at read replicas if needed |
| Multi-tenancy | single tenant `t1` | either keep `t1` and model customers as `organization` (as here), or create one Permify tenant per customer (`Tenancy.Create`) for hard isolation |
| Observability | logs | enable `tracer` / `meter` (OTLP) in `config.yaml`; alert on check latency and error rate |
| Failure mode | fail closed (503) | keep failing closed; add short client-side caching only for low-risk reads |
| Schema changes | `make bootstrap` | run bootstrap as a CI/CD step after `permify validate` passes |

## 7. Troubleshooting

* **`Unauthenticated` / 401 from Permify**: the service's `PERMIFY_API_KEY` doesn't
  match `PERMIFY_AUTHN_PRESHARED_KEYS`. Both come from `.env`. Recreate the
  containers after editing it: `docker compose up -d --force-recreate`.
* **`bootstrap` keeps retrying**: check `docker compose logs permify`. The usual
  causes are a wrong DB password, or an old `pg-data` volume created with a
  different password (`make clean` resets it).
* **The permify container is unhealthy**: the health check sends the API key with
  `grpc_health_probe`. Check that `PERMIFY_API_KEY` is set.
* **Check returns denied but you expected allowed**: write a scenario in
  `schema-test.yaml` and run `make validate`, or POST the same check to
  `localhost:3476/v1/tenants/t1/permissions/check` with the bearer header.
* **List permissions at a glance**: `POST /v1/tenants/t1/permissions/subject-permission`
  returns every permission a user has on one entity.

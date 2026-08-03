# Roadmap

This roadmap reflects current intent, not a commitment — priorities can shift based on
real-world usage and contributions. See [CHANGELOG.md](CHANGELOG.md) for what's already
shipped in v1.0.

## v1.1

- **WebSocket-based live updates** across the whole dashboard (scan progress already
  streams over `/ws/scan/{id}`; extend this pattern to workflow runs and cluster status
  instead of polling).
- **Notification center** in the web dashboard (scan completed, workflow failed, plugin
  error, etc.).
- **Export improvements**: bulk report export, CSV/SARIF output formats alongside the
  existing HTML/JSON/PDF.
- **Type-checking as a real gate**: incrementally annotate core modules and flip
  `mypy` from informational to blocking in CI, package by package (see
  [CONTRIBUTING.md](CONTRIBUTING.md)).

## v1.2

- **Plugin marketplace**: a discoverable registry/index for community plugins built
  against the `sdk/` interface, beyond the current built-in + local-directory model.
- **OAuth2** as an alternative to the current JWT/API-key auth for the REST API.
- **Redis-backed task queue** for scan/workflow scheduling, replacing the current
  in-process thread pool for better horizontal scaling alongside the distributed cluster
  engine.

## v2.0

- **Multi-tenant support**: isolated orgs/workspaces/projects on a shared deployment.
- **Kubernetes deployment**: Helm chart / manifests for the backend, frontend, and
  Postgres, building on the v1.0 Docker Compose stack.
- **Managed cloud deployment** option.
- **AI-assisted analysis**: LLM-backed summarization and prioritization of findings on
  top of the existing rule-based decision engine.

## Feedback

Have a request that isn't here? Open a GitHub issue — see [CONTRIBUTING.md](CONTRIBUTING.md).

# Security Policy

CyberRecon is a security reconnaissance tool. We take the security of the project
itself — not just the targets it scans — seriously.

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report it privately:
- Preferred: [GitHub Security Advisories](https://github.com/gkosklu251903/CyberRecon/security/advisories/new)
  for this repository.
- Alternative: email gkosklu251903@gmail.com with a description, reproduction steps,
  and impact.

You should expect an initial response within a few days. Once a fix is available, a
new release and advisory will be published; please allow time for coordinated
disclosure before sharing details publicly.

## Security defaults you should know about

CyberRecon ships with development-friendly defaults that are **not** safe for a
non-local deployment as-is. Before exposing the API/dashboard beyond `localhost`:

- **Rotate `CYBERRECON_JWT_SECRET`.** `config/api.yaml`'s `security.jwt.secret_key`
  defaults to a placeholder value committed to the repo on purpose (the same convention
  a fresh Django/Rails project ships an obviously-fake default secret key). Set the
  `CYBERRECON_JWT_SECRET` environment variable to a strong random value in any real
  deployment.
- **Rotate every seed user's password.** `config/api.yaml`'s seed users (`admin`,
  `analyst`, `viewer`) all ship with the password `changeme` (stored as a PBKDF2-HMAC-SHA256
  hash, never plaintext) so the API works out of the box. Change or remove them before
  exposing the API.
- **Set `CYBERRECON_DATABASE_URL` explicitly in production.** `config/database.yaml`'s
  committed `database:` section includes a placeholder `change_me` password; override it
  via the environment variable rather than editing real credentials into a tracked file.
- **Secrets are masked in reports.** Discovered API keys, JWTs, and other secret-pattern
  matches are masked (e.g. `sk_live_****************`) before being written to any
  HTML/JSON/PDF report — CyberRecon never persists a full secret value it finds.
- **JWTs are decoded, never cracked or forged.** The authentication/session analyzer
  structurally decodes JWTs it finds on a scanned target to read claims; it does not
  attempt to verify, brute-force, or forge signatures.
- **Run scans only against targets you're authorized to test.** CyberRecon is built
  for authorized security assessments, CTFs, and your own infrastructure. Do not use it
  against systems you don't have explicit permission to test.

## Dependency scanning

Every push and pull request runs `bandit` (static analysis) and `pip-audit` (known-CVE
dependency scanning) via [CI](.github/workflows/ci.yml). If `pip-audit` flags a
dependency, a patch release will bump it as soon as a fixed version is available.

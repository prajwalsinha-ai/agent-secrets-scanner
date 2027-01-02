# agent-secrets-scanner

Scan AI agent setups for leaked secrets and over-broad permissions.

Agent setups scatter secrets everywhere: skill files, MCP configs, `.env` files, prompts and code. One leaked API key in a committed file can be used by anyone who finds it. This tool finds those leaks before they ship.

## What it checks

| Rule | Severity | What it detects |
| --- | --- | --- |
| S-001 | high | AWS access key |
| S-002 | high | GitHub personal access token |
| S-003 | high | OpenAI API key |
| S-004 | high | Private key file header |
| S-005 | medium | Secret assigned in a config or `.env` file |
| S-006 | medium | Wildcard permission in an MCP config |
| S-007 | medium | Hardcoded secret in code |
| S-008 | low | Slack token |
| S-009 | high | AWS secret access key |
| S-010 | high | Google API key |
| S-011 | high | Stripe live secret key |
| S-012 | high | SendGrid API key |
| S-013 | high | Twilio API key |
| S-014 | high | Anthropic API key |
| S-015 | high | Discord bot token |
| S-016 | high | GitLab personal access token |
| S-017 | high | npm access token |
| S-018 | high | GitHub OAuth access token |
| S-019 | high | Telegram bot token |
| S-020 | high | Slack webhook URL |
| S-021 | high | Google OAuth access token |
| S-022 | high | Cloudflare API token |
| S-023 | high | Hugging Face access token |
| S-024 | high | Shopify access token |
| S-025 | high | DigitalOcean personal access token |
| S-026 | high | Square access token |
| S-027 | high | GitHub fine-grained personal access token |
| S-028 | high | PyPI API token |
| S-029 | high | GitHub App tokens (user-to-server, server-to-server, refresh; classic and new JWT form) |
| S-030 | high | Linear API key |
| S-031 | high | Mailgun API key |
| S-032 | high | Resend API key |
| S-033 | high | Postman API key |
| S-034 | high | New Relic user API key |
| S-035 | high | Datadog API key |
| S-036 | high | Grafana service account token |
| S-037 | high | Sentry personal auth token |
| S-038 | high | Replicate API token |
| S-039 | high | Supabase personal access token |
| S-040 | high | Groq API key |
| S-041 | high | OpenRouter API key |
| S-042 | high | xAI API key |
| S-043 | high | Perplexity API key |
| S-044 | high | Tavily API key |
| S-045 | high | Firecrawl API key |
| S-046 | high | LangSmith personal access token |
| S-047 | high | PlanetScale API token |
| S-048 | high | Vercel personal access token |
| S-049 | high | Google OAuth client secret |
| S-050 | high | Doppler token (personal, service, service account or CLI) |
| S-051 | high | Docker Hub access token (personal or organisation) |
| S-052 | high | Langfuse secret key |
| S-053 | high | Pinecone API key (legacy pcsk_ or new pckey_ form) |
| S-054 | high | ElevenLabs API key |
| S-055 | high | Together AI API key |
| S-056 | high | Cohere API key (keyword-gated, no distinctive prefix) |
| S-057 | high | PostHog personal API key |
| S-058 | high | Airtable personal access token |
| S-059 | high | Notion integration token (current ntn_ or legacy secret_ form) |
| S-060 | high | Figma personal access token |
| S-061 | high | HashiCorp Vault service or batch token |
| S-062 | high | Atlassian API token (Jira, Confluence, Bitbucket) |
| S-063 | high | Databricks personal access token |
| S-064 | high | Jina AI API key |
| S-065 | high | Fly.io access token (classic fo1_ or macaroon fm1a_/fm1r_/fm2_ form) |
| S-066 | high | Discord webhook URL (id and token in the path) |
| S-067 | high | Tailscale key (tskey-auth/api/client/webhook/scim) |
| S-068 | high | Stripe restricted live key (rk_live_) |
| S-069 | high | Heroku API key (v2 HRKU-AA form) |
| S-070 | high | Cerebras API key (csk- form) |
| S-071 | high | Fireworks AI API key (fw_ form) |
| S-072 | high | Modal proxy token (wk- id and ws- secret joined with a period) |
| S-073 | high | OpenAI service account or organisation admin key (sk-svcacct- / sk-admin- form) |
| S-074 | high | Netlify personal access token (nfp_ form) |
| S-075 | high | Anthropic Admin API key (sk-ant-admin01- form, no scopes) |
| S-076 | high | age secret key (AGE-SECRET-KEY-1 form; decrypts everything encrypted to its public key) |
| S-077 | high | Pulumi access token (pul- form; personal, organisation or team token granting stack access) |
| S-078 | high | Stripe webhook signing secret (whsec_ form; forges webhook events that pass signature checks) |
| S-079 | high | RubyGems API key (rubygems_ form; can push or yank gems as its owner) |
| S-080 | high | Slack app-level token (xapp- form; opens Socket Mode connections as the app) |
| S-081 | high | HCP Terraform API token (atlasv1 form; can drive runs and read workspace state) |
| S-082 | high | GitLab runner authentication token (glrt- classic or routable form; a cloned runner can steal jobs) |
| S-083 | high | 1Password service account token (ops_eyJ form; reads every vault granted to the service account) |
| S-084 | high | Sourcegraph access token (sgp_ form; acts as its owner against the Sourcegraph API) |
| S-085 | high | CircleCI API token (CCIPAT_/CCIPRJ_ form; acts as its owner against the CircleCI API) |
| S-086 | high | Supabase secret key (sb_secret_ form; bypasses row level security, publishable keys are not flagged) |
| S-087 | high | Buildkite token (bkua_ API access, bkct_/bkar_ agent, bkpat_/bkps_ portal and short-lived forms; can trigger builds or register a rogue agent) |
| S-088 | high | HubSpot private app access token (pat-na1-/pat-eu1- form with a UUID body; bearer access to the portal within its scopes) |
| S-089 | high | AWS temporary access key ID (ASIA form, 16 uppercase letters/digits; STS session credential, S-001 covers long-term AKIA only) |
| S-090 | high | Cartesia API key (sk_car_ form, admin sk_car_admin_ included; generates voice audio billed to the account) |
| S-091 | high | Deepgram API key (no prefix, exactly 40 lowercase hex characters, only flagged near the word deepgram; runs speech services billed to the project) |
| S-092 | high | RunPod API key (rpa_ prefix plus 20 or more letters/digits; scoped keys can create pods and call serverless endpoints billed to the account) |
| S-093 | high | Mistral AI API key (no prefix, exactly 32 letters/digits, only flagged near the word mistral; runs models billed to the workspace) |
| S-094 | high | Trigger.dev key (tr_dev_/tr_stg_/tr_prod_ environment keys, optional sk_, 20/24/30 letters/digits, and tr_pat_ personal access tokens; can trigger tasks and read runs and environment variables) |
| S-095 | high | DeepL authentication key (UUID form; free keys end in :fx and are flagged on their own, Pro keys only near the word deepl; spends the account translation quota) |
| S-096 | high | SonarQube token (squ_ user token acting as its owner, sqp_ project analysis or sqa_ global analysis token, each with a 40-character body; sqb_ badge tokens are not flagged) |
| S-097 | high | JSON Web Token (eyJ header and payload segments with a signature of 10 or more characters; a bearer credential that acts as its subject until it expires) |
| S-098 | high | Braintrust service token (bt-st- prefix plus 20 or more URL-safe characters; works anywhere a Braintrust API key is accepted, with the service account permission groups) |
| S-099 | high | Anthropic OAuth token (sk-ant-oat01- access token or sk-ant-ort01- refresh token from claude setup-token, 40 or more URL-safe characters; the refresh token can mint new access tokens, S-014 covers api03 keys and S-075 covers admin01 keys only) |
| S-100 | high | ClickUp personal token (pk_ form: 8 digits, an underscore and 32 uppercase letters or digits; acts as its owner across their ClickUp workspaces, Stripe publishable pk_live_ keys are not flagged) |
| S-101 | high | Database connection string with an embedded password (postgres, postgresql, mysql, mongodb, mongodb+srv, redis, rediss or amqp URI with a password of 8 or more characters before the host; placeholder passwords and environment-variable interpolation are not flagged) |
| S-102 | high | NVIDIA API key (nvapi- prefix from build.nvidia.com, 32 or more URL-safe characters; authorises calls to NVIDIA-hosted NIM models billed to the account, NGC personal keys are a different credential) |
| S-103 | high | Brave Search API key (BSA prefix plus exactly 27 letters, digits, underscores or hyphens; sent in the X-Subscription-Token header and spends the account search quota) |
| S-104 | high | Hugging Face organisation token (api_org_ prefix plus exactly 34 letters; acts for the whole organisation on the Hub, unlike a personal hf_ token) |
| S-105 | high | PGP private key block or DSA private key header (release and package signing keys; S-004 covers RSA, EC and OpenSSH headers only, and a leaked PGP key allows signature forgery) |
| S-106 | high | Apify API token (apify_api_ prefix plus 20 or more letters/digits; sent as a Bearer token or APIFY_TOKEN and can run Actors billed to the account, full access unless the token was limited when created) |
| S-107 | high | E2B API key (e2b_ prefix plus 20 or more letters/digits; starts code sandboxes for agents billed to the account, so a leaked key lets anyone run code at the owner's expense) |
| S-108 | high | Browserbase API key (bb_live_ prefix plus 20 or more URL-safe characters; sent in the X-BB-API-Key header to start cloud browser sessions for agents billed to the project) |
| S-109 | high | Composio API key (ak_ project key or oak_ organisation key plus exactly 20 URL-safe characters, or uak_ user key plus exactly 43; a project key has full access to one project and its connected accounts, so an agent holding one can act in connected apps) |
| S-110 | high | Daytona API key (dtn_ prefix plus 20 or more URL-safe characters; scoped to one organisation with per-resource permissions such as write:sandboxes and delete:sandboxes, so a leaked key can create sandboxes and run commands in them billed to the organisation, while the dtns_ in-sandbox secret placeholder is not flagged) |
| S-111 | high | Modal token secret (as- prefix plus 20 or more alphanumeric characters; paired with an ak- token id in MODAL_TOKEN_ID/MODAL_TOKEN_SECRET or .modal.toml, a leaked secret can run serverless functions and sandboxes billed to the workspace, while the ak- token id on its own is not flagged) |

| S-112 | high | Azure storage or Cosmos DB account key (AccountKey or SharedAccessKey field with an 88-character base64 value ending in ==; gives full access to the account data and can sign SAS tokens, while a bare base64 string without the field name is not flagged) |
| S-113 | high | Square OAuth application secret (sq0csp- prefix plus exactly 43 URL-safe characters; the application credential that can refresh or revoke seller OAuth tokens and impersonate the application to Square, while the sq0atp- access token is covered by S-026) |
| S-114 | high | Mapbox secret token (sk. prefix with an eyJ payload and signature segment; can carry write scopes for uploads, datasets and styles and belongs on servers only, while public pk. tokens are not flagged) |
| S-115 | high | Contentful management token (CFPAT- prefix plus 20 or more URL-safe characters; personal access token for the Content Management API that acts with the owner's roles in every space they can open, while delivery and preview tokens carry no such prefix) |
| S-116 | high | LaunchDarkly server SDK key (sdk- prefix plus a UUID-shaped body; must be kept secret because it reads the full flag ruleset for one environment including targeting rules, while mob- mobile keys and client-side IDs are public by design and are not flagged) |
| S-117 | high | PlanetScale OAuth token or database password (pscale_oauth_ acts with the user's rights against the API, pscale_pw_ gives direct access to one database branch, each plus 32 to 64 characters; the pscale_tkn_ service token is covered by S-047) |
| S-118 | high | GitBook token (gb_api_ personal API token plus 40 alphanumeric characters acting with the owner's access across their organisations, and gb_oauth_atok_ / gb_oauth_rtok_ OAuth and gb_scim_ SCIM tokens plus 43 base64url characters; no earlier rule covered GitBook) |
| S-119 | high | Paddle API key (69-character pdl_live_apikey_ or pdl_sdbx_apikey_ key with 26, 22 and 3 character segments; carries granular entity read and write permissions for the billing account, while client-side tokens are a separate credential without the apikey segment and are not flagged) |
| S-120 | high | Inngest signing key (signkey- prefix, an environment segment such as prod or branch, then a long lowercase hex body; the secret pre-shared key that authenticates requests between Inngest and the app and also works as a bearer <redacted> for the Inngest REST API, while a bare signkey- mention is not flagged) |
| S-121 | high | Sentry organization auth token (sntrys_ prefix, a base64 payload carrying the organisation slug, an underscore, then a 43-character secret suffix; bound to one organisation with a fixed CI permission set for source map uploads, releases and code mappings and shown only once, while a public Sentry DSN is not a secret and is not flagged) |
| S-122 | high | Polar access token (polar_oat_ organization token scoped to one organisation for products, checkouts, orders, subscriptions, customers and webhooks, and polar_at_u_ / polar_at_o_ OAuth access tokens, each plus 20 to 100 URL-safe characters; customer session polar_cst_ tokens are not flagged) |
| S-123 | high | Render API key (rnd_ prefix plus 20 or more letters/digits; shown only once, never expires and grants full access to its workspace with no scope restrictions, so a leaked key can deploy, change or delete services and read their environment; the separate rnd_cli_ login token is not flagged) |

| S-124 | high | Convex deploy key (prod:/dev: naming one deployment, or preview:/project: naming a team and project, then a pipe and a long eyJ base64 payload; a prod key can deploy code to the live backend and a project token controls the whole project, while the bare prod:<deployment> CONVEX_DEPLOYMENT marker carries no secret and is not flagged) |

Each finding has a rule id, a severity, a file and a line number.

## Use

```bash
python scanner.py .
python scanner.py skills/
python scanner.py .env --json
```

Exit code 0 means clean, 1 means findings were found.

## Example

`examples/leaky.env` is flagged, `examples/clean.env` is clean. Run:

```bash
python scanner.py examples/
```

## CI

`.github/workflows/test.yml` runs the tests on every push and pull request.

## Never commit a `.env` file

`.env` files hold real secrets, so they are ignored by `.gitignore` and must
never be committed. If you need to show what variables a setup expects, add
an `.env.example` with placeholder values only, never a real key or token.

## Contributing

Contributions are welcome. Please keep changes small and testable.

### How to add a rule

1. Add one tuple to the `RULES` list in `scanner.py`: `(rule_id, severity, regex)`.
   Rule ids run in order, e.g. the next new rule is `S-125`. Severity is one of
   `high`, `medium` or `low`.
2. Add a matching example to `examples/`: one file the rule flags and, where
   useful, one clean file it must not flag.
3. Add a test in `test_scanner.py` covering both the flagged and the clean case.
4. Update the rule table in this README.

### How to run the tests

```bash
python3 scanner.py examples/
python3 test_scanner.py
```

`scanner.py examples/` should exit 1 because the leaky examples are flagged,
and exit 0 on a clean directory. Both commands must pass before you open a PR.

### How to open a PR

1. Fork the repo and create a branch for your change.
2. Commit one focused change per commit, with a clear message.
3. Open a pull request describing what the change adds and how you tested it.
   Never include a real secret in an example, a test or a commit message.

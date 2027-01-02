"""Tests for agent-secrets-scanner. Run: python3 test_scanner.py"""
import tempfile
import unittest
from pathlib import Path
from scanner import scan_text, scan_path

class TestSecretsScanner(unittest.TestCase):
    def test_aws_access_key(self):
        self.assertEqual(scan_text("key = AKIAIOSFODNN7EXAMPLE")[0]["rule"], "S-001")

    def test_github_pat(self):
        self.assertEqual(scan_text("token = ghp_" + "A" * 36)[0]["rule"], "S-002")

    def test_openai_key(self):
        self.assertEqual(scan_text("OPENAI_API_KEY=sk-proj-FAKEEXAMPLEKEY1234567890")[0]["rule"], "S-003")

    def test_private_key_header(self):
        self.assertEqual(scan_text("-----BEGIN RSA PRIVATE KEY-----")[0]["rule"], "S-004")

    def test_aws_secret_access_key(self):
        line = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        self.assertEqual(scan_text(line)[0]["rule"], "S-009")
        self.assertEqual(scan_text("aws_secret_access_key = short"), [])

    def test_google_api_key(self):
        key = "AIza" + "A" * 35
        rules = {f["rule"] for f in scan_text("GOOGLE_API_KEY=" + key)}
        self.assertIn("S-010", rules)
        # Short or bare AIza strings must not trigger S-010
        # (S-005 may still flag the assignment itself; that is a different rule).
        short_rules = {f["rule"] for f in scan_text("GOOGLE_API_KEY=AIzaTooShort")}
        self.assertNotIn("S-010", short_rules)
        self.assertNotIn("S-010", {f["rule"] for f in scan_text("see AIza in the docs")})

    def test_stripe_live_secret_key(self):
        key = "sk_live_" + "A" * 24
        rules = {f["rule"] for f in scan_text("STRIPE_SECRET_KEY=" + key)}
        self.assertIn("S-011", rules)
        # Test-mode keys cannot touch production data, so they must not flag.
        test_key = "sk_test_" + "A" * 24
        self.assertNotIn("S-011", {f["rule"] for f in scan_text("STRIPE_SECRET_KEY=" + test_key)})
        # Short keys must not trigger S-011.
        self.assertNotIn("S-011", {f["rule"] for f in scan_text("STRIPE_SECRET_KEY=sk_live_short")})

    def test_sendgrid_api_key(self):
        key = "SG." + "A" * 22 + "." + "B" * 43
        rules = {f["rule"] for f in scan_text("SENDGRID_API_KEY=" + key)}
        self.assertIn("S-012", rules)
        # Wrong segment lengths must not trigger S-012.
        short_key = "SG." + "A" * 10 + "." + "B" * 43
        self.assertNotIn("S-012", {f["rule"] for f in scan_text("SENDGRID_API_KEY=" + short_key)})
        self.assertNotIn("S-012", {f["rule"] for f in scan_text("SENDGRID_API_KEY=SG.short.token")})
        self.assertNotIn("S-012", {f["rule"] for f in scan_text("see SG. in the docs")})

    def test_twilio_api_key(self):
        key = "SK" + "a1" * 16
        rules = {f["rule"] for f in scan_text("TWILIO_API_KEY=" + key)}
        self.assertIn("S-013", rules)
        # Short keys and non-hex characters must not trigger S-013.
        self.assertNotIn("S-013", {f["rule"] for f in scan_text("TWILIO_API_KEY=SK" + "a1" * 10)})
        self.assertNotIn("S-013", {f["rule"] for f in scan_text("TWILIO_API_KEY=SK" + "z" * 32)})
        self.assertNotIn("S-013", {f["rule"] for f in scan_text("see SK in the docs")})

    def test_anthropic_api_key(self):
        key = "sk-ant-api03-" + "A" * 95
        rules = {f["rule"] for f in scan_text("ANTHROPIC_API_KEY=" + key)}
        self.assertIn("S-014", rules)
        # Short keys and bare prefixes must not trigger S-014.
        self.assertNotIn("S-014", {f["rule"] for f in scan_text("ANTHROPIC_API_KEY=sk-ant-api03-short")})
        self.assertNotIn("S-014", {f["rule"] for f in scan_text("see sk-ant-api03- in the docs")})

    def test_discord_bot_token(self):
        token = "M" + "A" * 23 + "." + "B" * 6 + "." + "C" * 27
        rules = {f["rule"] for f in scan_text("DISCORD_BOT_TOKEN=" + token)}
        self.assertIn("S-015", rules)
        # Short third segment and wrong first letter must not trigger S-015.
        short = "M" + "A" * 23 + "." + "B" * 6 + "." + "C" * 10
        self.assertNotIn("S-015", {f["rule"] for f in scan_text("DISCORD_BOT_TOKEN=" + short)})
        wrong_start = "Z" + "A" * 23 + "." + "B" * 6 + "." + "C" * 27
        self.assertNotIn("S-015", {f["rule"] for f in scan_text("DISCORD_BOT_TOKEN=" + wrong_start)})
        self.assertNotIn("S-015", {f["rule"] for f in scan_text("see the bot token in the docs")})

    def test_gitlab_pat(self):
        token = "glpat-" + "A" * 20
        rules = {f["rule"] for f in scan_text("GITLAB_TOKEN=" + token)}
        self.assertIn("S-016", rules)
        # Short tokens and bare prefixes must not trigger S-016.
        self.assertNotIn("S-016", {f["rule"] for f in scan_text("GITLAB_TOKEN=glpat-" + "A" * 19)})
        self.assertNotIn("S-016", {f["rule"] for f in scan_text("see glpat- in the docs")})

    def test_npm_access_token(self):
        token = "npm_" + "a" * 36
        rules = {f["rule"] for f in scan_text("NPM_TOKEN=" + token)}
        self.assertIn("S-017", rules)
        # Short tokens and bare prefixes must not trigger S-017.
        self.assertNotIn("S-017", {f["rule"] for f in scan_text("NPM_TOKEN=npm_" + "a" * 35)})
        self.assertNotIn("S-017", {f["rule"] for f in scan_text("see npm_ in the docs")})

    def test_github_oauth_token(self):
        token = "gho_" + "a" * 36
        rules = {f["rule"] for f in scan_text("GITHUB_OAUTH_TOKEN=" + token)}
        self.assertIn("S-018", rules)
        # Short tokens and bare prefixes must not trigger S-018.
        self.assertNotIn("S-018", {f["rule"] for f in scan_text("GITHUB_OAUTH_TOKEN=gho_" + "a" * 35)})
        self.assertNotIn("S-018", {f["rule"] for f in scan_text("see gho_ in the docs")})
        # A classic PAT must not trigger S-018 (that is S-002).
        self.assertNotIn("S-018", {f["rule"] for f in scan_text("GITHUB_TOKEN=ghp_" + "A" * 36)})

    def test_telegram_bot_token(self):
        token = "123456789:" + "AA" + "A" * 33
        rules = {f["rule"] for f in scan_text("TELEGRAM_BOT_TOKEN=" + token)}
        self.assertIn("S-019", rules)
        # Short secrets, short bot ids and bare ids must not trigger S-019.
        self.assertNotIn("S-019", {f["rule"] for f in scan_text("TELEGRAM_BOT_TOKEN=123456789:" + "A" * 34)})
        self.assertNotIn("S-019", {f["rule"] for f in scan_text("TELEGRAM_BOT_TOKEN=123456:" + "AA" + "A" * 33)})
        self.assertNotIn("S-019", {f["rule"] for f in scan_text("see 123456789: in the docs")})
        # Times and ports are not bot tokens.
        self.assertNotIn("S-019", {f["rule"] for f in scan_text("meeting at 12:34 in the afternoon")})

    def test_slack_webhook_url(self):
        url = "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "C" * 24
        rules = {f["rule"] for f in scan_text("SLACK_WEBHOOK_URL=" + url)}
        self.assertIn("S-020", rules)
        # Short segments and bare webhook hosts must not trigger S-020.
        short = "https://hooks.slack.com/services/T" + "A" * 4 + "/B" + "B" * 8 + "/" + "C" * 24
        self.assertNotIn("S-020", {f["rule"] for f in scan_text("SLACK_WEBHOOK_URL=" + short)})
        self.assertNotIn("S-020", {f["rule"] for f in scan_text("see https://hooks.slack.com/services/ in the docs")})

    def test_google_oauth_access_token(self):
        token = "ya29." + "a" * 100
        rules = {f["rule"] for f in scan_text("GOOGLE_OAUTH_TOKEN=" + token)}
        self.assertIn("S-021", rules)
        # Short suffixes and bare prefixes must not trigger S-021.
        self.assertNotIn("S-021", {f["rule"] for f in scan_text("GOOGLE_OAUTH_TOKEN=ya29." + "a" * 19)})
        self.assertNotIn("S-021", {f["rule"] for f in scan_text("see ya29. in the docs")})
        # A Google API key is S-010, not S-021.
        self.assertNotIn("S-021", {f["rule"] for f in scan_text("GOOGLE_API_KEY=AIza" + "A" * 35)})

    def test_cloudflare_api_token(self):
        for prefix in ("cfk_", "cfut_", "cfat_"):
            token = prefix + "A" * 40
            rules = {f["rule"] for f in scan_text("CLOUDFLARE_API_TOKEN=" + token)}
            self.assertIn("S-022", rules)
        # Short suffixes and bare prefixes must not trigger S-022.
        self.assertNotIn("S-022", {f["rule"] for f in scan_text("CLOUDFLARE_API_TOKEN=cfk_" + "A" * 39)})
        self.assertNotIn("S-022", {f["rule"] for f in scan_text("see cfk_ in the docs")})
        # An Access service token (cfast_) is a different credential type.
        self.assertNotIn("S-022", {f["rule"] for f in scan_text("CLOUDFLARE_ACCESS_TOKEN=cfast_" + "A" * 40)})

    def test_huggingface_access_token(self):
        token = "hf_" + "A1" * 17
        rules = {f["rule"] for f in scan_text("HF_TOKEN=" + token)}
        self.assertIn("S-023", rules)
        # Short suffixes and bare prefixes must not trigger S-023.
        self.assertNotIn("S-023", {f["rule"] for f in scan_text("HF_TOKEN=hf_" + "A" * 10)})
        self.assertNotIn("S-023", {f["rule"] for f in scan_text("see hf_ in the docs")})
        # Long hf_-prefixed identifiers (e.g. class names) are not tokens.
        self.assertNotIn("S-023", {f["rule"] for f in scan_text("hf_TokenizerFastLoaderForSequenceModels")})

    def test_shopify_access_token(self):
        for prefix in ("shpat_", "shpca_", "shppa_", "shpss_"):
            token = prefix + "a1" * 16
            rules = {f["rule"] for f in scan_text("SHOPIFY_ACCESS_TOKEN=" + token)}
            self.assertIn("S-024", rules)
        # Short suffixes, non-hex characters and bare prefixes must not trigger S-024.
        self.assertNotIn("S-024", {f["rule"] for f in scan_text("SHOPIFY_ACCESS_TOKEN=shpat_" + "a1" * 15)})
        self.assertNotIn("S-024", {f["rule"] for f in scan_text("SHOPIFY_ACCESS_TOKEN=shpat_" + "z" * 32)})
        self.assertNotIn("S-024", {f["rule"] for f in scan_text("see shpat_ in the docs")})
        # A different prefix is not a Shopify token.
        self.assertNotIn("S-024", {f["rule"] for f in scan_text("SHOPIFY_ACCESS_TOKEN=shpxy_" + "a1" * 16)})

    def test_digitalocean_pat(self):
        token = "dop_v1_" + "a1" * 32
        rules = {f["rule"] for f in scan_text("DIGITALOCEAN_TOKEN=" + token)}
        self.assertIn("S-025", rules)
        # Short suffixes, non-hex characters and bare prefixes must not trigger S-025.
        self.assertNotIn("S-025", {f["rule"] for f in scan_text("DIGITALOCEAN_TOKEN=dop_v1_" + "a1" * 31 + "a")})
        self.assertNotIn("S-025", {f["rule"] for f in scan_text("DIGITALOCEAN_TOKEN=dop_v1_" + "z" * 64)})
        self.assertNotIn("S-025", {f["rule"] for f in scan_text("see dop_v1_ in the docs")})

    def test_square_access_token(self):
        token = "sq0atp-" + "a1" * 11
        rules = {f["rule"] for f in scan_text("SQUARE_ACCESS_TOKEN=" + token)}
        self.assertIn("S-026", rules)
        # Short suffixes and bare prefixes must not trigger S-026.
        self.assertNotIn("S-026", {f["rule"] for f in scan_text("SQUARE_ACCESS_TOKEN=sq0atp_" + "a1" * 10)})
        self.assertNotIn("S-026", {f["rule"] for f in scan_text("see sq0atp- in the docs")})
        # The EAAA form is also a Square token shape in gitleaks, but a bare
        # 22-char EAAA string collides with hex hashes, so it is not matched.

    def test_github_fine_grained_pat(self):
        token = "github_pat_" + "A1" * 41
        rules = {f["rule"] for f in scan_text("GITHUB_TOKEN=" + token)}
        self.assertIn("S-027", rules)
        # Short suffixes and bare prefixes must not trigger S-027.
        self.assertNotIn("S-027", {f["rule"] for f in scan_text("GITHUB_TOKEN=github_pat_" + "A1" * 40 + "A")})
        self.assertNotIn("S-027", {f["rule"] for f in scan_text("see github_pat_ in the docs")})
        # A classic PAT is S-002, not S-027.
        self.assertNotIn("S-027", {f["rule"] for f in scan_text("GITHUB_TOKEN=ghp_" + "A1" * 18)})

    def test_pypi_api_token(self):
        token = "pypi-AgEIcHlwaS5vcmc" + "A1" * 25
        rules = {f["rule"] for f in scan_text("PYPI_API_TOKEN=" + token)}
        self.assertIn("S-028", rules)
        # Short suffixes and bare prefixes must not trigger S-028.
        self.assertNotIn("S-028", {f["rule"] for f in scan_text("PYPI_API_TOKEN=pypi-AgEIcHlwaS5vcmc" + "A1" * 10)})
        self.assertNotIn("S-028", {f["rule"] for f in scan_text("see pypi-AgEIcHlwaS5vcmc in the docs")})

    def test_github_app_tokens(self):
        # Classic 36-char form: user-to-server, server-to-server, refresh.
        for prefix in ("ghu_", "ghs_", "ghr_"):
            token = prefix + "a" * 36
            rules = {f["rule"] for f in scan_text("GITHUB_TOKEN=" + token)}
            self.assertIn("S-029", rules)
        # New server-to-server form since Oct 2026: ghs_<app id>_<JWT>.
        # The JWT segments use base64url, including hyphens.
        new_token = "ghs_15368_" + "eyJhbGciOiJFUzI1NiJ9" + "." + "A" * 100 + "." + "B-_" * 20
        rules = {f["rule"] for f in scan_text("GITHUB_TOKEN=" + new_token)}
        self.assertIn("S-029", rules)
        # Short tokens, bare prefixes and two-segment JWTs must not trigger S-029.
        self.assertNotIn("S-029", {f["rule"] for f in scan_text("GITHUB_TOKEN=ghu_" + "a" * 35)})
        self.assertNotIn("S-029", {f["rule"] for f in scan_text("see ghs_ in the docs")})
        self.assertNotIn("S-029", {f["rule"] for f in scan_text("GITHUB_TOKEN=ghs_15368_" + "A" * 20 + "." + "B" * 20)})
        # Classic PATs and OAuth tokens are other rules, not S-029.
        self.assertNotIn("S-029", {f["rule"] for f in scan_text("GITHUB_TOKEN=ghp_" + "A" * 36)})
        self.assertNotIn("S-029", {f["rule"] for f in scan_text("GITHUB_TOKEN=gho_" + "A" * 36)})

    def test_linear_api_key(self):
        token = "lin_api_" + "A" * 40
        rules = {f["rule"] for f in scan_text("LINEAR_API_KEY=" + token)}
        self.assertIn("S-030", rules)
        # Short tokens and bare prefixes must not trigger S-030.
        self.assertNotIn("S-030", {f["rule"] for f in scan_text("LINEAR_API_KEY=lin_api_" + "A" * 39)})
        self.assertNotIn("S-030", {f["rule"] for f in scan_text("see lin_api_ in the docs")})
        # Linear OAuth client secrets use a different prefix, not lin_api_.
        self.assertNotIn("S-030", {f["rule"] for f in scan_text("LINEAR_CLIENT_SECRET=lin_oauth_" + "A" * 40)})

    def test_mailgun_api_key(self):
        # Legacy form: key- + 32 hex chars, with "mailgun" nearby
        # (gitleaks mailgun-private-api-token rule).
        token = "key-" + "a1" * 16
        rules = {f["rule"] for f in scan_text("MAILGUN_API_KEY=" + token)}
        self.assertIn("S-031", rules)
        # Key before the keyword also flags.
        rules = {f["rule"] for f in scan_text(token + " # mailgun api key")}
        self.assertIn("S-031", rules)
        # Current form: 32 hex - 8 hex - 8 hex, with "mailgun" nearby.
        new_token = "a1" * 16 + "-" + "b2" * 4 + "-" + "c3" * 4
        rules = {f["rule"] for f in scan_text("MAILGUN_API_KEY=" + new_token)}
        self.assertIn("S-031", rules)
        # Bare key- values with no mailgun context must not trigger S-031.
        self.assertNotIn("S-031", {f["rule"] for f in scan_text("API_KEY=" + token)})
        # Public validation keys use pubkey-, not key-.
        self.assertNotIn("S-031", {f["rule"] for f in scan_text("MAILGUN_PUBKEY=pubkey-" + "a1" * 16)})
        # Short keys and bare prefixes must not trigger S-031.
        self.assertNotIn("S-031", {f["rule"] for f in scan_text("MAILGUN_API_KEY=key-" + "a1" * 15)})
        self.assertNotIn("S-031", {f["rule"] for f in scan_text("see key- in the mailgun docs")})

    def test_resend_api_key(self):
        # Resend keys are re_ + 8-char identifier + _ + 24-char secret
        # (LeakWatch Resend rule; LatchDog: second part at least 20 chars).
        token = "re_" + "Ab3dEf7h" + "_" + "K9mN2pQ4rS6tU8vW0xY1zA3b"
        rules = {f["rule"] for f in scan_text("RESEND_API_KEY=" + token)}
        self.assertIn("S-032", rules)
        # Short identifiers, short secrets and bare prefixes must not trigger S-032.
        self.assertNotIn("S-032", {f["rule"] for f in scan_text("RESEND_API_KEY=re_" + "A" * 7 + "_" + "B" * 24)})
        self.assertNotIn("S-032", {f["rule"] for f in scan_text("RESEND_API_KEY=re_" + "A" * 8 + "_" + "B" * 19)})
        self.assertNotIn("S-032", {f["rule"] for f in scan_text("see re_ in the docs")})

    def test_postman_api_key(self):
        # Postman API keys are PMAK- + 24 hex chars + - + 34 hex chars
        # (gitleaks postman-api-token rule; also TruffleHog and Google
        # osv-scalibr Postman detectors). The key acts with the minting
        # user's permissions across their Postman workspaces.
        token = "PMAK-" + "a1" * 12 + "-" + "b2" * 17
        rules = {f["rule"] for f in scan_text("POSTMAN_API_KEY=" + token)}
        self.assertIn("S-033", rules)
        # Short segments, non-hex characters and bare prefixes must not trigger S-033.
        self.assertNotIn("S-033", {f["rule"] for f in scan_text("POSTMAN_API_KEY=PMAK-" + "a1" * 11 + "-a" + "b2" * 17)})
        self.assertNotIn("S-033", {f["rule"] for f in scan_text("POSTMAN_API_KEY=PMAK-" + "a1" * 12 + "-" + "b2" * 16)})
        self.assertNotIn("S-033", {f["rule"] for f in scan_text("POSTMAN_API_KEY=PMAK-" + "z" * 24 + "-" + "b2" * 17)})
        self.assertNotIn("S-033", {f["rule"] for f in scan_text("see PMAK- in the docs")})
        # Collection access tokens (PMAT-) are a different credential type.
        self.assertNotIn("S-033", {f["rule"] for f in scan_text("POSTMAN_API_KEY=PMAT-" + "a1" * 12 + "-" + "b2" * 17)})

    def test_new_relic_user_api_key(self):
        # New Relic user API keys are NRAK- + 27 alphanumeric chars
        # (gitleaks new-relic-user-api-key rule; also TruffleHog and New
        # Relic docs). The key acts as the user via NerdGraph and the REST
        # API, with that user's full account permissions.
        token = "NRAK-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b"
        rules = {f["rule"] for f in scan_text("NEW_RELIC_API_KEY=" + token)}
        self.assertIn("S-034", rules)
        # Short keys, over-long keys and bare prefixes must not trigger S-034.
        self.assertNotIn("S-034", {f["rule"] for f in scan_text("NEW_RELIC_API_KEY=NRAK-" + "a1" * 13)})
        self.assertNotIn("S-034", {f["rule"] for f in scan_text("NEW_RELIC_API_KEY=NRAK-" + "a" * 28)})
        self.assertNotIn("S-034", {f["rule"] for f in scan_text("see NRAK- in the docs")})
        # Insert keys (NRII-) and browser keys (NRJS-) are different
        # credential types and are not matched by this rule.
        self.assertNotIn("S-034", {f["rule"] for f in scan_text("NEW_RELIC_INSERT_KEY=NRII-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4")})
        self.assertNotIn("S-034", {f["rule"] for f in scan_text("NEW_RELIC_BROWSER_KEY=NRJS-" + "a1b2c3d4e5f6a7b8")})

    def test_datadog_api_key(self):
        # Datadog API keys are 32 lowercase hex chars (gitleaks datadog
        # rule; also TruffleHog and the pleno-dlp Datadog detector). A bare
        # 32-hex string is an MD5 hash, so the rule is keyword-gated: the
        # key must appear near "datadog" or a DD_API_KEY assignment. The
        # key authenticates to the Datadog API for submitting metrics and
        # logs and reading org data.
        token = "a1b2c3d4" * 4
        rules = {f["rule"] for f in scan_text("DATADOG_API_KEY=" + token)}
        self.assertIn("S-035", rules)
        rules = {f["rule"] for f in scan_text("dd_api_key: '" + token + "'")}
        self.assertIn("S-035", rules)
        rules = {f["rule"] for f in scan_text("datadog api key is " + token)}
        self.assertIn("S-035", rules)
        rules = {f["rule"] for f in scan_text(token + " is the datadog key")}
        self.assertIn("S-035", rules)
        # A bare 32-hex string with no Datadog context is an MD5 hash and
        # must not trigger S-035; neither must a short or over-long key.
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("md5 checksum: " + token)})
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("DATADOG_API_KEY=" + token[:31])})
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("DATADOG_API_KEY=" + token + "a")})
        # The keyword must be near the key: datadog mentioned far away
        # on the same line does not count.
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("datadog " + "x" * 90 + " key " + token)})
        # Datadog application keys (40 hex) are a different credential
        # type and are not matched by this rule.
        app_key = "a1b2c3d4" * 5
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("DD_APP_KEY=" + app_key)})
        self.assertNotIn("S-035", {f["rule"] for f in scan_text("datadog app key " + app_key)})

    def test_grafana_service_account_token(self):
        # Token built dynamically so no fake key sits in the repo.
        token = "glsa_" + "Ab3dEf6h" * 4 + "_" + "a1b2c3d4"
        rules = {f["rule"] for f in scan_text("GRAFANA_TOKEN=" + token)}
        self.assertIn("S-036", rules)
        # Wrong body length, missing checksum, and non-hex checksum
        # must not trigger the rule.
        self.assertNotIn("S-036", {f["rule"] for f in scan_text("glsa_" + "A" * 31 + "_a1b2c3d4")})
        self.assertNotIn("S-036", {f["rule"] for f in scan_text("glsa_" + "A" * 32)})
        self.assertNotIn("S-036", {f["rule"] for f in scan_text("glsa_" + "A" * 32 + "_zzzzzzzz")})
        # Grafana Cloud access-policy tokens (glc_) are a different
        # credential type and are not matched by this rule.
        self.assertNotIn("S-036", {f["rule"] for f in scan_text("glc_" + "A" * 40)})

    def test_sentry_personal_auth_token(self):
        # Token built dynamically so no fake key sits in the repo.
        token = "sntryu_" + "a1b2c3d4" * 8
        rules = {f["rule"] for f in scan_text("SENTRY_AUTH_TOKEN=" + token)}
        self.assertIn("S-037", rules)
        # Wrong length and non-hex body must not trigger the rule.
        self.assertNotIn("S-037", {f["rule"] for f in scan_text("sntryu_" + "a" * 63)})
        self.assertNotIn("S-037", {f["rule"] for f in scan_text("sntryu_" + "z" * 64)})
        # Sentry organisation tokens (sntrys_) and DSNs are different
        # credential types; DSNs are not secrets and are not matched.
        self.assertNotIn("S-037", {f["rule"] for f in scan_text("sntrys_" + "A" * 64)})
        self.assertNotIn("S-037", {f["rule"] for f in scan_text("https://public@o0.ingest.sentry.io/0")})

    def test_replicate_api_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Replicate tokens are 40 characters and always start with r8_.
        token = "r8_" + "Ab3dEf6h" * 4 + "Ab3dE"
        self.assertEqual(len(token), 40)
        rules = {f["rule"] for f in scan_text("REPLICATE_API_TOKEN=" + token)}
        self.assertIn("S-038", rules)
        # Wrong lengths must not trigger the rule.
        self.assertNotIn("S-038", {f["rule"] for f in scan_text("r8_" + "A" * 36)})
        self.assertNotIn("S-038", {f["rule"] for f in scan_text("r8_" + "A" * 38)})
        # A bare r8_ mention in docs is not a token.
        self.assertNotIn("S-038", {f["rule"] for f in scan_text("tokens start with r8_")})

    def test_env_secret_assignment(self):
        self.assertEqual(scan_text("DB_PASSWORD=supersecret123")[0]["rule"], "S-005")

    def test_wildcard_permission(self):
        self.assertEqual(scan_text('"permissions": ["*"]')[0]["rule"], "S-006")

    def test_slack_token(self):
        self.assertEqual(scan_text("xoxb-123456789012-abcdefghij")[0]["rule"], "S-008")

    def test_clean_text(self):
        self.assertEqual(scan_text("OPENAI_API_KEY="), [])
        self.assertEqual(scan_text("hello world, nothing secret here"), [])

    def test_clean_example_is_clean(self):
        self.assertEqual(scan_path("examples/clean.env"), [])

    def test_supabase_personal_access_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Supabase management PATs start with sbp_ plus 40 lowercase
        # letters, digits, underscores or hyphens.
        token = "sbp_" + "a1b2c3d4e5" * 4
        rules = {f["rule"] for f in scan_text("SUPABASE_ACCESS_TOKEN=" + token)}
        self.assertIn("S-039", rules)
        # Wrong lengths must not trigger the rule.
        self.assertNotIn("S-039", {f["rule"] for f in scan_text("sbp_" + "a" * 39)})
        self.assertNotIn("S-039", {f["rule"] for f in scan_text("sbp_" + "a" * 41)})
        # A bare sbp_ mention in docs is not a token.
        self.assertNotIn("S-039", {f["rule"] for f in scan_text("tokens start with sbp_")})
        # Project keys are a different credential type, not matched here.
        self.assertNotIn("S-039", {f["rule"] for f in scan_text("sb_publishable_" + "a" * 40)})

    def test_groq_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # Groq API keys start with gsk_ followed by a long alphanumeric
        # string (40+ chars); they authenticate to the Groq API.
        token = "gsk_" + "A1" * 26
        rules = {f["rule"] for f in scan_text("GROQ_API_KEY=" + token)}
        self.assertIn("S-040", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-040", {f["rule"] for f in scan_text("gsk_" + "A" * 39)})
        # A bare gsk_ mention in docs is not a key.
        self.assertNotIn("S-040", {f["rule"] for f in scan_text("keys start with gsk_")})

    def test_openrouter_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # OpenRouter API keys are sk-or-v1- plus 64 lowercase hex chars;
        # they spend credits across many models, so a leak is high risk.
        token = "sk-or-v1-" + "a1b2c3d4" * 8
        rules = {f["rule"] for f in scan_text("OPENROUTER_API_KEY=" + token)}
        self.assertIn("S-041", rules)
        # Wrong lengths must not trigger the rule.
        self.assertNotIn("S-041", {f["rule"] for f in scan_text("sk-or-v1-" + "a" * 63)})
        self.assertNotIn("S-041", {f["rule"] for f in scan_text("sk-or-v1-" + "a" * 65)})
        # Non-hex characters must not trigger the rule.
        self.assertNotIn("S-041", {f["rule"] for f in scan_text("sk-or-v1-" + "g" * 64)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-041", {f["rule"] for f in scan_text("keys start with sk-or-v1-")})

    def test_xai_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # xAI API keys start with xai- followed by a long alphanumeric
        # string; they authenticate to the Grok API and spend credits.
        token = "xai-" + "Ab3" * 20
        rules = {f["rule"] for f in scan_text("XAI_API_KEY=" + token)}
        self.assertIn("S-042", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-042", {f["rule"] for f in scan_text("xai-" + "A" * 39)})
        # Management keys (xai-token-...) are a different credential type.
        self.assertNotIn("S-042", {f["rule"] for f in scan_text("xai-token-" + "A" * 40)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-042", {f["rule"] for f in scan_text("keys start with xai-")})

    def test_perplexity_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # Perplexity API keys are pplx- plus 48 letters/digits (gitleaks
        # perplexity-api-key rule); they are bearer credentials that
        # spend the account's Sonar API quota.
        token = "pplx-" + "A" * 48
        rules = {f["rule"] for f in scan_text("PERPLEXITY_API_KEY=" + token)}
        self.assertIn("S-043", rules)
        # Wrong lengths must not trigger the rule.
        self.assertNotIn("S-043", {f["rule"] for f in scan_text("pplx-" + "A" * 47)})
        self.assertNotIn("S-043", {f["rule"] for f in scan_text("pplx-" + "A" * 49)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-043", {f["rule"] for f in scan_text("keys start with pplx-")})

    def test_tavily_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # Tavily API keys are tvly- plus 40 to 100 letters, digits and
        # hyphens (some carry an environment segment such as dev-);
        # they run searches and extraction against the account's credits.
        token = "tvly-" + "A" * 48
        rules = {f["rule"] for f in scan_text("TAVILY_API_KEY=" + token)}
        self.assertIn("S-044", rules)
        # The dev- environment segment form is the same credential.
        dev_token = "tvly-dev-" + "B" * 40
        self.assertIn("S-044", {f["rule"] for f in scan_text(dev_token)})
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-044", {f["rule"] for f in scan_text("tvly-" + "A" * 39)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-044", {f["rule"] for f in scan_text("keys start with tvly-")})

    def test_firecrawl_api_key(self):
        # Token built dynamically so no fake key sits in the repo.
        # Firecrawl API keys are fc- plus 32 lowercase hex characters
        # (detection rules tolerate up to 48); they run scraping and
        # crawling against the team's credits.
        token = "fc-" + "a1" * 16
        rules = {f["rule"] for f in scan_text("FIRECRAWL_API_KEY=" + token)}
        self.assertIn("S-045", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-045", {f["rule"] for f in scan_text("fc-" + "a" * 31)})
        # Uppercase or non-hex bodies are not Firecrawl keys.
        self.assertNotIn("S-045", {f["rule"] for f in scan_text("fc-" + "A" * 32)})
        self.assertNotIn("S-045", {f["rule"] for f in scan_text("fc-" + "g" * 32)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-045", {f["rule"] for f in scan_text("keys start with fc-")})

    def test_langsmith_personal_access_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # LangSmith personal access tokens are lsv2_pt_ plus 32 hex
        # characters, an underscore and 10 more hex characters; they
        # act as the creating user, so a leak can expose traces with
        # prompts, model outputs and tool inputs.
        token = "lsv2_" + "pt_" + "a1" * 16 + "_" + "b2" * 5
        rules = {f["rule"] for f in scan_text("LANGSMITH_API_KEY=" + token)}
        self.assertIn("S-046", rules)
        # A truncated second block must not trigger the rule.
        self.assertNotIn("S-046", {f["rule"] for f in scan_text("lsv2_pt_" + "a" * 32 + "_" + "b" * 9)})
        # Non-hex bodies are not LangSmith personal tokens.
        self.assertNotIn("S-046", {f["rule"] for f in scan_text("lsv2_pt_" + "g" * 32 + "_" + "b" * 10)})
        # A bare prefix mention in docs is not a token.
        self.assertNotIn("S-046", {f["rule"] for f in scan_text("tokens start with lsv2_pt_")})

    def test_planetscale_api_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # PlanetScale API tokens are pscale_tkn_ plus 32 to 64
        # word, equals, dot or hyphen characters (gitleaks
        # planetscale-api-token rule); they call the PlanetScale
        # API for the organisation they were created in.
        token = "pscale_" + "tkn_" + "aB3-" * 9 + "aB3x"
        rules = {f["rule"] for f in scan_text("PLANETSCALE_TOKEN=" + token)}
        self.assertIn("S-047", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-047", {f["rule"] for f in scan_text("pscale_tkn_" + "a" * 31)})
        # Database passwords and OAuth tokens are different
        # credential types and are not matched by this rule.
        self.assertNotIn("S-047", {f["rule"] for f in scan_text("pscale_pw_" + "a" * 40)})
        self.assertNotIn("S-047", {f["rule"] for f in scan_text("pscale_oauth_" + "a" * 40)})
        # A bare prefix mention in docs is not a token.
        self.assertNotIn("S-047", {f["rule"] for f in scan_text("tokens start with pscale_tkn_")})

    def test_vercel_personal_access_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Vercel personal access tokens start with vcp_ since the
        # Feb 2026 token-format change and are shown only once;
        # they act as their creator via the REST API and CLI.
        # The pre-prefix tokens were 24 alphanumeric characters,
        # so require at least that many after the prefix.
        token = "vcp_" + "aB3" * 12
        rules = {f["rule"] for f in scan_text("VERCEL_TOKEN=" + token)}
        self.assertIn("S-048", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-048", {f["rule"] for f in scan_text("vcp_" + "a" * 23)})
        # Other vc-prefixed credential types are not matched here.
        self.assertNotIn("S-048", {f["rule"] for f in scan_text("vci_" + "a" * 36)})
        # A bare prefix mention in docs is not a token.
        self.assertNotIn("S-048", {f["rule"] for f in scan_text("tokens start with vcp_")})

    def test_google_oauth_client_secret(self):
        # Secret built dynamically so no fake key sits in the repo.
        # Google OAuth client secrets start with GOCSPX- followed by
        # exactly 28 URL-safe characters; with the client ID they let
        # an app exchange sign-in codes for tokens, so they must stay
        # on the server. This is a different credential from a Google
        # API key (S-010) or an OAuth access token (S-021).
        secret = "GOCSPX-" + ("Ab3_-xY9" * 4)[:28]
        rules = {f["rule"] for f in scan_text("GOOGLE_CLIENT_SECRET=" + secret)}
        self.assertIn("S-049", rules)
        # Too short or too long after the prefix must not trigger it.
        self.assertNotIn("S-049", {f["rule"] for f in scan_text("GOCSPX-" + "a" * 27)})
        self.assertNotIn("S-049", {f["rule"] for f in scan_text("GOCSPX-" + "a" * 29)})
        # A bare prefix mention in docs is not a secret.
        self.assertNotIn("S-049", {f["rule"] for f in scan_text("secrets start with GOCSPX-")})

    def test_doppler_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Doppler tokens share a 40 to 44 character alphanumeric body
        # and differ by prefix: dp.pt. personal (everything its user
        # can do), dp.sa. service account, dp.ct. CLI, and dp.st.
        # service (one config, optionally with an environment segment
        # like dp.st.dev.). A leaked one can hand over every secret
        # Doppler stores for that scope, so it must never be committed.
        body = "aB3" * 14  # 42 characters
        for prefix in ("dp.pt.", "dp.sa.", "dp.ct.", "dp.st.", "dp.st.dev."):
            rules = {f["rule"] for f in scan_text("DOPPLER_TOKEN=" + prefix + body)}
            self.assertIn("S-050", rules, prefix)
        # Too short a body must not trigger the rule.
        self.assertNotIn("S-050", {f["rule"] for f in scan_text("dp.pt." + "a" * 39)})
        # Unknown dp. prefixes are not matched here.
        self.assertNotIn("S-050", {f["rule"] for f in scan_text("dp.xx." + body)})
        # A bare prefix mention in docs is not a token.
        self.assertNotIn("S-050", {f["rule"] for f in scan_text("tokens start with dp.pt.")})

    def test_docker_hub_access_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Docker Hub personal access tokens start with dckr_pat_ and
        # organisation access tokens with dckr_oat_, followed by 27 or
        # more URL-safe characters. Either one signs in to Docker Hub
        # in place of a password and carries its repository access,
        # so a leaked token can push images as its owner.
        body = "aB3-_" * 7  # 35 characters
        for prefix in ("dckr_pat_", "dckr_oat_"):
            rules = {f["rule"] for f in scan_text("DOCKER_TOKEN=" + prefix + body)}
            self.assertIn("S-051", rules, prefix)
        # Too short a body must not trigger the rule.
        self.assertNotIn("S-051", {f["rule"] for f in scan_text("dckr_pat_" + "a" * 26)})
        # Unknown dckr_ prefixes are not matched here.
        self.assertNotIn("S-051", {f["rule"] for f in scan_text("dckr_xxx_" + body)})
        # A bare prefix mention in docs is not a token.
        self.assertNotIn("S-051", {f["rule"] for f in scan_text("tokens start with dckr_pat_")})

    def test_langfuse_secret_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Langfuse project secret keys start with sk-lf- followed by
        # a UUID (self-hosted setups may use 32 or more hex chars).
        # With the public key it authenticates to the Langfuse API
        # and can read or write project traces, so it stays secret.
        # The pk-lf- public key is an identifier, not a secret.
        body = "-".join(["a1b2c3d4", "e5f6", "4789", "8abc", "def012345678"])
        rules = {f["rule"] for f in scan_text("LANGFUSE_SECRET_KEY=sk-lf-" + body)}
        self.assertIn("S-052", rules)
        rules = {f["rule"] for f in scan_text("LANGFUSE_SECRET_KEY=sk-lf-" + "a1b2" * 8)}
        self.assertIn("S-052", rules)
        # The public key must not trigger the rule.
        self.assertNotIn("S-052", {f["rule"] for f in scan_text("LANGFUSE_PUBLIC_KEY=pk-lf-" + body)})
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-052", {f["rule"] for f in scan_text("sk-lf-" + "a" * 31)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-052", {f["rule"] for f in scan_text("keys start with sk-lf-")})

    def test_pinecone_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Pinecone project API keys used to start with pcsk_; new keys
        # are pckey_<public-label>_<unique-key> per Pinecone's docs.
        # Either form authenticates to the project's data and control
        # plane APIs, so a leaked key can read and write its indexes.
        body = "aB3-_" * 7  # 35 characters
        rules = {f["rule"] for f in scan_text("PINECONE_API_KEY=pcsk_" + body)}
        self.assertIn("S-053", rules)
        rules = {f["rule"] for f in scan_text("PINECONE_API_KEY=pckey_prod-" + "x" + "_" + body)}
        self.assertIn("S-053", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-053", {f["rule"] for f in scan_text("pcsk_" + "a" * 19)})
        self.assertNotIn("S-053", {f["rule"] for f in scan_text("pckey_prod_" + "a" * 19)})
        # The new form needs its public label segment.
        self.assertNotIn("S-053", {f["rule"] for f in scan_text("pckey_" + "a" * 35)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-053", {f["rule"] for f in scan_text("keys start with pcsk_ or pckey_")})

    def test_elevenlabs_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # ElevenLabs keys start with sk_ (underscore, not a dash)
        # followed by exactly 48 lowercase hex characters, and are
        # sent in the xi-api-key header. A leaked key can spend the
        # account's voice credits and reach its voices.
        body = "a1b2c3d4" * 6  # 48 lowercase hex characters
        rules = {f["rule"] for f in scan_text("ELEVENLABS_API_KEY=sk_" + body)}
        self.assertIn("S-054", rules)
        # Wrong length must not trigger the rule.
        self.assertNotIn("S-054", {f["rule"] for f in scan_text("sk_" + body[:-1])})
        self.assertNotIn("S-054", {f["rule"] for f in scan_text("sk_" + body + "a")})
        # Uppercase hex is not the ElevenLabs shape.
        self.assertNotIn("S-054", {f["rule"] for f in scan_text("sk_" + body.upper())})
        # The dash form belongs to other vendors, not this rule.
        self.assertNotIn("S-054", {f["rule"] for f in scan_text("sk-" + body)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-054", {f["rule"] for f in scan_text("keys start with sk_")})

    def test_together_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Together AI project keys start with tgp_v1_ followed by a
        # long URL-safe body, are shown only once, and anyone holding
        # one can spend the project's credits.
        body = "aB3-_xY9" * 5  # 40 URL-safe characters
        rules = {f["rule"] for f in scan_text("TOGETHER_API_KEY=tgp_v1_" + body)}
        self.assertIn("S-055", rules)
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-055", {f["rule"] for f in scan_text("tgp_v1_" + "a" * 15)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-055", {f["rule"] for f in scan_text("keys start with tgp_v1_")})

    def test_cohere_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Cohere keys have no distinctive prefix: they are 40
        # alphanumeric characters, so the rule is keyword-gated on
        # "cohere" or CO_API_KEY, matching the gitleaks
        # cohere-api-token rule. A bare 40-character string is too
        # common to flag on its own.
        body = "aB3xY9kQ" * 5  # 40 alphanumeric characters
        rules = {f["rule"] for f in scan_text("COHERE_API_KEY=" + body)}
        self.assertIn("S-056", rules)
        rules = {f["rule"] for f in scan_text("CO_API_KEY=" + body)}
        self.assertIn("S-056", rules)
        # Without the keyword, a bare 40-character string is not flagged.
        self.assertNotIn("S-056", {f["rule"] for f in scan_text("value=" + body)})
        # Wrong length near the keyword must not trigger the rule.
        self.assertNotIn("S-056", {f["rule"] for f in scan_text("COHERE_API_KEY=" + body[:-1])})
        self.assertNotIn("S-056", {f["rule"] for f in scan_text("COHERE_API_KEY=" + body + "a")})

    def test_posthog_personal_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # PostHog personal API keys start with phx_ followed by a long
        # alphanumeric body. They can read and write account data, so
        # they must stay server-side. The phc_ project token is
        # designed to be public and must not trigger this rule.
        body = "aB3xY9kQ" * 5  # 40 alphanumeric characters
        rules = {f["rule"] for f in scan_text("POSTHOG_PERSONAL_API_KEY=phx_" + body)}
        self.assertIn("S-057", rules)
        # The public project token must not trigger the rule.
        self.assertNotIn("S-057", {f["rule"] for f in scan_text("NEXT_PUBLIC_POSTHOG_KEY=phc_" + body)})
        # Too short after the prefix must not trigger the rule.
        self.assertNotIn("S-057", {f["rule"] for f in scan_text("phx_" + "a" * 19)})
        # A bare prefix mention in docs is not a key.
        self.assertNotIn("S-057", {f["rule"] for f in scan_text("personal keys start with phx_")})

    def test_airtable_personal_access_token(self):
        # Token built dynamically so no fake key sits in the repo.
        # Airtable personal access tokens are pat + a 14-character
        # alphanumeric id, a dot, then a 64-character hex secret.
        # They act as the creating user within their scopes and base
        # access, so a leak exposes the bases they can open. Legacy
        # key... API keys stopped working in February 2024 and are
        # deliberately not matched.
        token = "pat" + "aB3xY9kQ7mN2pL" + "." + "0123456789abcdef" * 4
        rules = {f["rule"] for f in scan_text("AIRTABLE_TOKEN=" + token)}
        self.assertIn("S-058", rules)
        # Short lookalikes and a bare prefix mention must not trigger it.
        self.assertNotIn("S-058", {f["rule"] for f in scan_text("patshort.captions")})
        self.assertNotIn("S-058", {f["rule"] for f in scan_text("tokens start with pat")})
        # Wrong secret length must not trigger the rule.
        short = "pat" + "aB3xY9kQ7mN2pL" + "." + "0123456789abcdef" * 3
        self.assertNotIn("S-058", {f["rule"] for f in scan_text(short)})


    def test_notion_integration_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Current Notion integration tokens start with ntn_ and older
        # ones with secret_, followed by a long alphanumeric body.
        # Either acts as the integration and can read and write the
        # pages and databases shared with it.
        body = "aB3xY9kQ" * 5  # 40 alphanumeric characters
        for prefix in ("ntn_", "secret_"):
            rules = {f["rule"] for f in scan_text("NOTION_TOKEN=" + prefix + body)}
            self.assertIn("S-059", rules)
        # Short lookalikes and bare prefix mentions must not trigger it.
        self.assertNotIn("S-059", {f["rule"] for f in scan_text("ntn_" + "a" * 29)})
        self.assertNotIn("S-059", {f["rule"] for f in scan_text("tokens start with ntn_ or secret_")})
        self.assertNotIn("S-059", {f["rule"] for f in scan_text("secret_key_name_here")})

    def test_figma_personal_access_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Current Figma personal access tokens start with figd_ and
        # carry a long URL-safe body. The token calls the Figma REST
        # API as its owner, within the scopes it was granted.
        body = "aB3xY9kQ-_" * 4  # 40 URL-safe characters
        rules = {f["rule"] for f in scan_text("FIGMA_TOKEN=figd_" + body)}
        self.assertIn("S-060", rules)
        # Short lookalikes and bare prefix mentions must not trigger it.
        self.assertNotIn("S-060", {f["rule"] for f in scan_text("figd_" + "a" * 19)})
        self.assertNotIn("S-060", {f["rule"] for f in scan_text("tokens start with figd_")})

    def test_hashicorp_vault_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Vault service tokens start with hvs. and batch tokens with
        # hvb. Modern tokens carry a long URL-safe body; older and
        # root tokens use a 24-character body. Either reaches whatever
        # its Vault policies allow, including stored secrets.
        for kind in ("s", "b"):
            prefix = "hv" + kind + "."
            modern = "aB3xY9kQ-_" * 10  # 100 URL-safe characters
            rules = {f["rule"] for f in scan_text("VAULT_TOKEN=" + prefix + modern)}
            self.assertIn("S-061", rules)
            legacy = "aB3xY9kQ" * 3  # 24 alphanumeric characters
            rules = {f["rule"] for f in scan_text("VAULT_TOKEN=" + prefix + legacy)}
            self.assertIn("S-061", rules)
        # Short or in-between lookalikes and bare mentions must not trigger it.
        prefix = "hv" + "s."
        self.assertNotIn("S-061", {f["rule"] for f in scan_text(prefix + "a" * 23)})
        self.assertNotIn("S-061", {f["rule"] for f in scan_text(prefix + "a" * 50)})
        self.assertNotIn("S-061", {f["rule"] for f in scan_text("tokens start with " + prefix)})
        # Recovery tokens are a different, short-lived credential type.
        self.assertNotIn("S-061", {f["rule"] for f in scan_text("hv" + "r." + "a" * 100)})

    def test_atlassian_api_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Current Atlassian API tokens start with ATATT3 (commonly
        # ATATT3xFfGF0) followed by a long URL-safe body; Atlassian
        # varies the length. The token acts as its owner on Jira,
        # Confluence and Bitbucket within its scopes.
        body = "xFfGF0" + "aB3xY9kQ-_" * 18  # 186 characters after ATATT3
        rules = {f["rule"] for f in scan_text("JIRA_TOKEN=" + "ATATT3" + body)}
        self.assertIn("S-062", rules)
        # Equals padding at the end is part of some token bodies.
        rules = {f["rule"] for f in scan_text("ATATT3" + body + "==")}
        self.assertIn("S-062", rules)
        # Short lookalikes, lowercase prefixes and bare mentions must
        # not trigger it. Older prefix-less tokens are deliberately
        # not matched: without context they look like any short string.
        self.assertNotIn("S-062", {f["rule"] for f in scan_text("ATATT3" + "a" * 49)})
        self.assertNotIn("S-062", {f["rule"] for f in scan_text("atatt3" + body)})
        self.assertNotIn("S-062", {f["rule"] for f in scan_text("tokens start with ATATT3")})

    def test_databricks_personal_access_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Databricks personal access tokens start with dapi followed
        # by exactly 32 lowercase hex characters, sometimes with a
        # dash and a single digit at the end. The token calls the
        # workspace REST API as its owner.
        body = "0123456789abcdef" * 2  # 32 lowercase hex characters
        rules = {f["rule"] for f in scan_text("DATABRICKS_TOKEN=" + "dapi" + body)}
        self.assertIn("S-063", rules)
        rules = {f["rule"] for f in scan_text("dapi" + body + "-2")}
        self.assertIn("S-063", rules)
        # Short, long, uppercase and bare mentions must not trigger it.
        self.assertNotIn("S-063", {f["rule"] for f in scan_text("dapi" + body[:31])})
        self.assertNotIn("S-063", {f["rule"] for f in scan_text("dapi" + body + "a")})
        self.assertNotIn("S-063", {f["rule"] for f in scan_text("dapi" + body.upper())})
        self.assertNotIn("S-063", {f["rule"] for f in scan_text("tokens start with dapi")})

    def test_jina_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Jina AI keys are 65 characters long and start with jina_,
        # leaving a 60 character body. One key covers Reader, Search,
        # Embeddings and Reranker and spends the account token balance.
        body = "aB3-_x" * 10  # 60 URL-safe characters
        rules = {f["rule"] for f in scan_text("JINA_API_KEY=" + "jina_" + body)}
        self.assertIn("S-064", rules)
        # Short, long and bare mentions must not trigger it.
        self.assertNotIn("S-064", {f["rule"] for f in scan_text("jina_" + body[:59])})
        self.assertNotIn("S-064", {f["rule"] for f in scan_text("jina_" + body + "a")})
        self.assertNotIn("S-064", {f["rule"] for f in scan_text("keys start with jina_")})

    def test_flyio_access_token(self):
        # Tokens built dynamically so no fake token sits in the repo.
        # Classic Fly.io organisation tokens are fo1_ plus exactly 43
        # characters. Newer macaroon tokens use fm1a_, fm1r_ or fm2_
        # plus a long base64 body of at least 100 characters, often
        # with equals padding. A broad token can deploy apps, open
        # SSH sessions and read or set app secrets.
        classic = "aB3-_x" * 7 + "a"  # 43 URL-safe characters
        rules = {f["rule"] for f in scan_text("FLY_API_TOKEN=" + "fo1_" + classic)}
        self.assertIn("S-065", rules)
        macaroon = "aB3+/x" * 17  # 102 base64 characters
        for prefix in ("fm1a_", "fm1r_", "fm2_"):
            rules = {f["rule"] for f in scan_text(prefix + macaroon + "==")}
            self.assertIn("S-065", rules)
        # Short, long and bare mentions must not trigger it.
        self.assertNotIn("S-065", {f["rule"] for f in scan_text("fo1_" + classic[:42])})
        self.assertNotIn("S-065", {f["rule"] for f in scan_text("fo1_" + classic + "a")})
        self.assertNotIn("S-065", {f["rule"] for f in scan_text("fm2_" + macaroon[:99])})
        self.assertNotIn("S-065", {f["rule"] for f in scan_text("tokens start with fo1_ or fm2_")})

    def test_discord_webhook_url(self):
        # URL built dynamically so no fake webhook sits in the repo.
        # A Discord webhook URL carries the webhook id (a snowflake)
        # and its token in the path; anyone holding the full URL can
        # post into the channel as the webhook, no login needed.
        # The token is a long URL-safe string, commonly 68 chars.
        hook_id = "123456789012345678"  # 18 digit snowflake shape
        token = "aB3-_x" * 11 + "ab"  # 68 URL-safe characters
        for host in ("discord.com", "discordapp.com", "canary.discord.com"):
            url = "https://" + host + "/api/webhooks/" + hook_id + "/" + token
            rules = {f["rule"] for f in scan_text("DISCORD_WEBHOOK=" + url)}
            self.assertIn("S-066", rules)
        # Short token, short id, other hosts and bare mentions of the
        # endpoint must not trigger it.
        base = "https://" + "discord.com" + "/api/webhooks/"
        self.assertNotIn("S-066", {f["rule"] for f in scan_text(base + hook_id + "/" + token[:59])})
        self.assertNotIn("S-066", {f["rule"] for f in scan_text(base + hook_id[:16] + "/" + token)})
        other = "https://" + "example.com" + "/api/webhooks/" + hook_id + "/" + token
        self.assertNotIn("S-066", {f["rule"] for f in scan_text(other)})
        self.assertNotIn("S-066", {f["rule"] for f in scan_text("post to /api/webhooks/ with your token")})

    def test_tailscale_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Tailscale keys are tskey-<type>-<id>-<secret>: auth keys
        # enrol a device into the tailnet, api/client keys call the
        # API, webhook/scim keys guard those endpoints. Default
        # gitleaks rules do not detect them.
        key_id = "k" + "Ab3dEf7h" + "CNTRL"
        secret = "Zx9Qw8Er" * 4  # 32 characters
        for kind in ("auth", "api", "client", "webhook", "scim"):
            key = "tskey-" + kind + "-" + key_id + "-" + secret
            rules = {f["rule"] for f in scan_text("TS_AUTHKEY=" + key)}
            self.assertIn("S-067", rules)
        # Short secret, missing secret segment, unknown type and
        # bare mentions must not trigger it.
        short = "tskey-auth-" + key_id + "-" + secret[:15]
        self.assertNotIn("S-067", {f["rule"] for f in scan_text(short)})
        self.assertNotIn("S-067", {f["rule"] for f in scan_text("tskey-auth-" + key_id)})
        unknown = "tskey-foo-" + key_id + "-" + secret
        self.assertNotIn("S-067", {f["rule"] for f in scan_text(unknown)})
        self.assertNotIn("S-067", {f["rule"] for f in scan_text("generate a tskey-auth key in the admin console")})

    def test_stripe_restricted_live_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Stripe restricted keys start with rk_live_ (or rk_test_ in
        # test mode) followed by 24 or more letters/digits. They are
        # server-side secret keys limited to the permissions granted
        # at creation, and Stripe recommends them over full secret
        # keys, especially when giving a key to an AI agent. S-011
        # covers sk_live_ only, so a leaked rk_live_ key was missed.
        body = "aB3xY9" * 8  # 48 alphanumeric characters
        rules = {f["rule"] for f in scan_text("STRIPE_KEY=" + "rk_live_" + body)}
        self.assertIn("S-068", rules)
        # Short body, test-mode and publishable keys, and bare
        # mentions of the prefix must not trigger it.
        self.assertNotIn("S-068", {f["rule"] for f in scan_text("rk_live_" + body[:23])})
        self.assertNotIn("S-068", {f["rule"] for f in scan_text("rk_test_" + body)})
        self.assertNotIn("S-068", {f["rule"] for f in scan_text("pk_live_" + body)})
        self.assertNotIn("S-068", {f["rule"] for f in scan_text("restricted keys start with rk_live_")})

    def test_heroku_api_key_v2(self):
        # Key built dynamically so no fake key sits in the repo.
        # Heroku API keys in the current v2 format start with
        # HRKU-AA followed by 58 letters, digits, underscores or
        # hyphens. The key authenticates to the Heroku Platform API
        # as its owner, so a leaked one can deploy, reconfigure or
        # delete apps and read their config vars.
        body = "aB3xY9_-" * 7 + "aB"  # 58 characters
        rules = {f["rule"] for f in scan_text("HEROKU_API_KEY=" + "HRKU-AA" + body)}
        self.assertIn("S-069", rules)
        # Short or over-long bodies, a different prefix and bare
        # mentions of the prefix must not trigger it. The older
        # UUID form is deliberately not matched: without a nearby
        # heroku keyword it is indistinguishable from any UUID.
        self.assertNotIn("S-069", {f["rule"] for f in scan_text("HRKU-AA" + body[:57])})
        self.assertNotIn("S-069", {f["rule"] for f in scan_text("HRKU-AA" + body + "x")})
        self.assertNotIn("S-069", {f["rule"] for f in scan_text("HRKU-AB" + body)})
        self.assertNotIn("S-069", {f["rule"] for f in scan_text("heroku keys start with HRKU-AA")})

    def test_cerebras_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Cerebras Inference keys start with csk- followed by
        # exactly 48 lowercase letters or digits. The key spends
        # the account's inference credits, so a leaked one can be
        # used by anyone until it is deleted in the console.
        body = "a1b2c3d4" * 6  # 48 lowercase alphanumeric characters
        rules = {f["rule"] for f in scan_text("CEREBRAS_API_KEY=" + "csk-" + body)}
        self.assertIn("S-070", rules)
        # Short or over-long bodies, uppercase characters and bare
        # mentions of the prefix must not trigger it.
        self.assertNotIn("S-070", {f["rule"] for f in scan_text("csk-" + body[:47])})
        self.assertNotIn("S-070", {f["rule"] for f in scan_text("csk-" + body + "x")})
        self.assertNotIn("S-070", {f["rule"] for f in scan_text("csk-" + body.upper())})
        self.assertNotIn("S-070", {f["rule"] for f in scan_text("cerebras keys start with csk-")})

    def test_fireworks_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Fireworks AI keys start with fw_ followed by exactly 40
        # alphanumeric characters. The key spends the account's
        # inference credits, so a leaked one can be used by anyone
        # until it is deleted in the Fireworks console.
        body = "aB3xY9zQ" * 5  # 40 alphanumeric characters
        rules = {f["rule"] for f in scan_text("FIREWORKS_API_KEY=" + "fw_" + body)}
        self.assertIn("S-071", rules)
        # Short or over-long bodies, a different prefix and bare
        # mentions of the prefix must not trigger it.
        self.assertNotIn("S-071", {f["rule"] for f in scan_text("fw_" + body[:39])})
        self.assertNotIn("S-071", {f["rule"] for f in scan_text("fw_" + body + "x")})
        self.assertNotIn("S-071", {f["rule"] for f in scan_text("fx_" + body)})
        self.assertNotIn("S-071", {f["rule"] for f in scan_text("fireworks keys start with fw_")})

    def test_modal_proxy_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # A Modal proxy token is a token id and token secret joined
        # with a period, wk-<id>.ws-<secret>, sent as one Bearer
        # value to Modal Model APIs and billed to the workspace.
        # Body lengths are not documented, so each side needs at
        # least 16 alphanumeric characters.
        token_id = "aB3xY9zQ" * 3  # 24 alphanumeric characters
        token_secret = "mN4pR8sT" * 3
        token = "wk-" + token_id + ".ws-" + token_secret
        rules = {f["rule"] for f in scan_text("MODAL_PROXY_TOKEN=" + token)}
        self.assertIn("S-072", rules)
        # Either half alone, a short half, the ak-/as- API token
        # pair (a different credential type) and bare mentions of
        # the prefixes must not trigger it.
        self.assertNotIn("S-072", {f["rule"] for f in scan_text("wk-" + token_id)})
        self.assertNotIn("S-072", {f["rule"] for f in scan_text("ws-" + token_secret)})
        self.assertNotIn("S-072", {f["rule"] for f in scan_text("wk-short.ws-" + token_secret)})
        self.assertNotIn("S-072", {f["rule"] for f in scan_text("ak-" + token_id + ".as-" + token_secret)})
        self.assertNotIn("S-072", {f["rule"] for f in scan_text("modal proxy tokens look like wk-...ws-...")})

    def test_openai_service_account_and_admin_key(self):
        # Keys built dynamically so no fake key sits in the repo.
        # OpenAI service account keys start with sk-svcacct- and
        # organisation admin keys with sk-admin-, each followed by
        # a long URL-safe body (58 or 74 chars, the T3BlbkFJ marker,
        # then the same length again). An admin key drives the
        # organisation management API and can create new keys, so
        # it is the most sensitive OpenAI credential. S-003 covers
        # sk- and sk-proj- only: the admin/svcacct segment stops
        # its alphanumeric count well below 20, so both were missed.
        admin_body = "aB3xY9zQ" * 7 + "aB"  # 58 characters
        svc_body = "aB3xY9zQ" * 9 + "aB"  # 74 characters
        admin_key = "sk-" + "admin-" + admin_body + "T3BlbkFJ" + admin_body
        svc_key = "sk-" + "svcacct-" + svc_body + "T3BlbkFJ" + svc_body
        rules = {f["rule"] for f in scan_text("OPENAI_ADMIN_KEY=" + admin_key)}
        self.assertIn("S-073", rules)
        rules = {f["rule"] for f in scan_text("OPENAI_API_KEY=" + svc_key)}
        self.assertIn("S-073", rules)
        # A short body, a project key (S-003's job) and bare
        # mentions of the prefixes must not trigger it.
        self.assertNotIn("S-073", {f["rule"] for f in scan_text("sk-" + "admin-" + admin_body[:39])})
        self.assertNotIn("S-073", {f["rule"] for f in scan_text("sk-" + "proj-" + svc_body)})
        self.assertNotIn("S-073", {f["rule"] for f in scan_text("admin keys start with sk-admin-")})

    def test_netlify_personal_access_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Netlify personal access tokens are nfp_ plus 36
        # alphanumeric characters (40 in total). The token acts as
        # its creator on every team they belong to, with no scopes,
        # so it can deploy, reconfigure or delete their sites.
        body = "aB3xY9zQ" * 4 + "aB3x"  # 36 alphanumeric characters
        rules = {f["rule"] for f in scan_text("NETLIFY_AUTH_TOKEN=nfp_" + body)}
        self.assertIn("S-074", rules)
        # Short, long and bare mentions must not trigger it.
        self.assertNotIn("S-074", {f["rule"] for f in scan_text("nfp_" + body[:35])})
        self.assertNotIn("S-074", {f["rule"] for f in scan_text("nfp_" + body + "x")})
        self.assertNotIn("S-074", {f["rule"] for f in scan_text("tokens start with nfp_")})
        # CLI, OAuth, app and build tokens use other nf prefixes and
        # are different credential types, not matched by this rule.
        for prefix in ("nfc_", "nfo_", "nfu_", "nfb_"):
            self.assertNotIn("S-074", {f["rule"] for f in scan_text(prefix + body)})

    def test_anthropic_admin_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Anthropic Admin API keys are sk-ant-admin01- plus 93
        # URL-safe characters ending in AA. They have no scopes:
        # one key can manage users, workspaces and every other
        # key in the organisation, so a leak is root-level.
        body = "aB3xY9zQ" * 11 + "aB3xY"  # 93 characters
        key = "sk-ant-" + "admin01-" + body + "AA"
        rules = {f["rule"] for f in scan_text("ANTHROPIC_ADMIN_KEY=" + key)}
        self.assertIn("S-075", rules)
        # Short body, wrong ending, an inference key (S-014's job)
        # and a bare mention of the prefix must not trigger it.
        self.assertNotIn("S-075", {f["rule"] for f in scan_text("sk-ant-" + "admin01-" + body[:92] + "AA")})
        self.assertNotIn("S-075", {f["rule"] for f in scan_text("sk-ant-" + "admin01-" + body + "BB")})
        self.assertNotIn("S-075", {f["rule"] for f in scan_text("sk-ant-" + "api03-" + body + "AA")})
        self.assertNotIn("S-075", {f["rule"] for f in scan_text("admin keys start with sk-ant-admin01-")})

    def test_age_secret_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # An age secret key is AGE-SECRET-KEY-1 plus at least 58
        # uppercase bech32 characters (classic X25519 form; newer
        # hybrid keys are longer). Whoever holds it can decrypt
        # everything encrypted to the matching age1 public key,
        # which is why SOPS and age setups keep it off the repo.
        body = "QPZRY9X8" * 7 + "QP"  # 58 bech32 characters
        key = "AGE-SECRET-" + "KEY-1" + body
        rules = {f["rule"] for f in scan_text("SOPS_AGE_KEY=" + key)}
        self.assertIn("S-076", rules)
        # A longer hybrid-style body still matches.
        rules = {f["rule"] for f in scan_text(key + "QPZRY9X8" * 10)}
        self.assertIn("S-076", rules)
        # Short body, non-bech32 characters (B, I, O, 1 are not in
        # the alphabet), a public age1 key and a bare mention of
        # the prefix must not trigger it.
        self.assertNotIn("S-076", {f["rule"] for f in scan_text("AGE-SECRET-" + "KEY-1" + body[:57])})
        self.assertNotIn("S-076", {f["rule"] for f in scan_text("AGE-SECRET-" + "KEY-1" + "B" * 58)})
        self.assertNotIn("S-076", {f["rule"] for f in scan_text("age1" + body.lower())})
        self.assertNotIn("S-076", {f["rule"] for f in scan_text("secret keys start with AGE-SECRET-KEY-1")})

    def test_pulumi_access_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Pulumi access tokens are pul- plus exactly 40 lowercase
        # hexadecimal characters. Personal, organisation and team
        # tokens all share the form. A token logs the CLI in
        # non-interactively and grants access to the owner's
        # stacks, whose configuration may hold further secrets,
        # and a deploy-capable token can change the infrastructure
        # those stacks manage.
        body = "a1b2c3d4e5" * 4  # 40 lowercase hex characters
        rules = {f["rule"] for f in scan_text("PULUMI_ACCESS_TOKEN=" + "pul-" + body)}
        self.assertIn("S-077", rules)
        # Short, long, uppercase and non-hex bodies, and a bare
        # mention of the prefix, must not trigger it.
        self.assertNotIn("S-077", {f["rule"] for f in scan_text("pul-" + body[:39])})
        self.assertNotIn("S-077", {f["rule"] for f in scan_text("pul-" + body + "a")})
        self.assertNotIn("S-077", {f["rule"] for f in scan_text("pul-" + body.upper())})
        self.assertNotIn("S-077", {f["rule"] for f in scan_text("pul-" + "g" * 40)})
        self.assertNotIn("S-077", {f["rule"] for f in scan_text("tokens start with pul-")})

    def test_stripe_webhook_signing_secret(self):
        # Secret built dynamically so no fake secret sits in the repo.
        # Stripe webhook signing secrets are whsec_ plus at least 32
        # alphanumeric characters. Whoever holds one can forge
        # Stripe webhook events that pass signature verification,
        # faking payment confirmations an app then acts on.
        body = "a1B2c3D4" * 4  # 32 alphanumeric characters
        rules = {f["rule"] for f in scan_text("STRIPE_WEBHOOK_SECRET=" + "wh" + "sec_" + body)}
        self.assertIn("S-078", rules)
        # A longer body still matches.
        rules = {f["rule"] for f in scan_text("wh" + "sec_" + body + "e5F6")}
        self.assertIn("S-078", rules)
        # Short body, a publishable key, and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-078", {f["rule"] for f in scan_text("wh" + "sec_" + body[:31])})
        self.assertNotIn("S-078", {f["rule"] for f in scan_text("pk_live_" + body)})
        self.assertNotIn("S-078", {f["rule"] for f in scan_text("webhook secrets start with whsec_")})

    def test_rubygems_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # RubyGems API keys are rubygems_ plus exactly 48 lowercase
        # hexadecimal characters. A key with push scope can publish
        # or yank gems as its owner, so a leaked one can ship a
        # malicious version of a trusted library to everyone who
        # installs it.
        body = "a1b2c3d4e5f6" * 4  # 48 lowercase hex characters
        rules = {f["rule"] for f in scan_text("GEM_HOST_API_KEY=" + "ruby" + "gems_" + body)}
        self.assertIn("S-079", rules)
        # Short, long, uppercase and non-hex bodies, and a bare
        # mention of the prefix, must not trigger it.
        self.assertNotIn("S-079", {f["rule"] for f in scan_text("ruby" + "gems_" + body[:47])})
        self.assertNotIn("S-079", {f["rule"] for f in scan_text("ruby" + "gems_" + body + "a")})
        self.assertNotIn("S-079", {f["rule"] for f in scan_text("ruby" + "gems_" + body.upper())})
        self.assertNotIn("S-079", {f["rule"] for f in scan_text("ruby" + "gems_" + "g" * 48)})
        self.assertNotIn("S-079", {f["rule"] for f in scan_text("keys start with rubygems_")})

    def test_slack_app_level_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Slack app-level tokens are xapp-<digit>-<9 to 12 uppercase
        # letters/digits>-<10 to 15 digits>-<64 lowercase hex>. They
        # open Socket Mode connections as the app, so a holder can
        # receive the events and payloads the app is subscribed to.
        tail = "a1b2c3d4" * 8  # 64 lowercase hex characters
        token = "xa" + "pp-1-A0123456789-12345678901234-" + tail
        rules = {f["rule"] for f in scan_text("SLACK_APP_TOKEN=" + token)}
        self.assertIn("S-080", rules)
        # Short tail, long tail, uppercase tail, a bot token shape
        # and a bare mention of the prefix must not trigger it.
        self.assertNotIn("S-080", {f["rule"] for f in scan_text(token[:-1])})
        self.assertNotIn("S-080", {f["rule"] for f in scan_text(token + "a")})
        self.assertNotIn("S-080", {f["rule"] for f in scan_text(token[:-64] + tail.upper())})
        self.assertNotIn("S-080", {f["rule"] for f in scan_text("xoxb-1234567890-1234567890-" + "aB3" * 8)})
        self.assertNotIn("S-080", {f["rule"] for f in scan_text("app tokens start with xapp-")})

    def test_terraform_cloud_api_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # HCP Terraform (Terraform Cloud) API tokens are 14
        # alphanumeric characters, the literal label atlasv1, then
        # a 60 to 70 character body. A user, team or organisation
        # token can drive runs and read workspace state, which
        # often holds further secrets in plain text.
        prefix = "a1b2c3d4e5f6g7"  # 14 alphanumeric characters
        body = "Ab3-_" * 13  # 65 characters
        token = prefix + ".atlas" + "v1." + body
        rules = {f["rule"] for f in scan_text("TF_TOKEN=" + token)}
        self.assertIn("S-081", rules)
        # Short prefix, short body, long body, an uppercase label
        # and a bare mention of the label must not trigger it.
        self.assertNotIn("S-081", {f["rule"] for f in scan_text(prefix[:13] + ".atlas" + "v1." + body)})
        self.assertNotIn("S-081", {f["rule"] for f in scan_text(prefix + ".atlas" + "v1." + body[:59])})
        self.assertNotIn("S-081", {f["rule"] for f in scan_text(prefix + ".atlas" + "v1." + body + "a" * 6)})
        self.assertNotIn("S-081", {f["rule"] for f in scan_text(prefix + ".ATLAS" + "V1." + body)})
        self.assertNotIn("S-081", {f["rule"] for f in scan_text("tokens contain atlasv1")})

    def test_gitlab_runner_authentication_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # A GitLab runner authentication token lets a runner fetch
        # jobs; a cloned runner holding it can steal those jobs and
        # whatever secrets they carry. Classic form is glrt- plus
        # exactly 20 characters. The routable form is glrt-t, a
        # digit, an underscore, a longer body, then two dot
        # separated suffixes.
        prefix = "gl" + "rt-"
        classic = prefix + "Ab3_-" * 4  # 20 characters
        routable = prefix + "t1_" + "Ab3_-" * 8 + ".01.abc1234"
        self.assertIn("S-082", {f["rule"] for f in scan_text("token = " + classic)})
        self.assertIn("S-082", {f["rule"] for f in scan_text("token = " + routable)})
        # Short classic, long classic, routable without its suffixes,
        # a personal access token shape and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-082", {f["rule"] for f in scan_text(classic[:-1])})
        self.assertNotIn("S-082", {f["rule"] for f in scan_text(classic + "a")})
        self.assertNotIn("S-082", {f["rule"] for f in scan_text(routable.rsplit(".", 2)[0])})
        self.assertNotIn("S-082", {f["rule"] for f in scan_text("gl" + "pat-" + "Ab3_-" * 4)})
        self.assertNotIn("S-082", {f["rule"] for f in scan_text("runner tokens start with " + prefix)})

    def test_onepassword_service_account_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # 1Password service account tokens start with ops_ followed
        # by a base64 JSON envelope (eyJ) and a long body; gitleaks
        # requires at least 250 body characters. Possession alone
        # reads every vault granted to the service account, with no
        # master password or biometric prompt.
        prefix = "ops_" + "eyJ"
        token = prefix + "Ab3+" * 65  # 260 body characters
        rules = {f["rule"] for f in scan_text("OP_SERVICE_ACCOUNT_TOKEN=" + token)}
        self.assertIn("S-083", rules)
        # A short body, a missing envelope marker, a near prefix
        # and a bare mention of the prefix must not trigger it.
        self.assertNotIn("S-083", {f["rule"] for f in scan_text(prefix + "Ab3+" * 62)})
        self.assertNotIn("S-083", {f["rule"] for f in scan_text("ops_" + "Ab3+" * 65)})
        self.assertNotIn("S-083", {f["rule"] for f in scan_text("ops_" + "eyK" + "Ab3+" * 65)})
        self.assertNotIn("S-083", {f["rule"] for f in scan_text("service account tokens start with ops_")})

    def test_sourcegraph_access_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Sourcegraph access tokens are sgp_ plus 40 hex characters,
        # optionally with a 16-hex instance segment or a local segment
        # before the secret part (gitleaks sourcegraph-access-token).
        # The token acts as its owner against the Sourcegraph API.
        prefix = "sg" + "p_"
        body = "a1b2c3d4" * 5  # 40 hex characters
        self.assertIn("S-084", {f["rule"] for f in scan_text("token = " + prefix + body)})
        self.assertIn("S-084", {f["rule"] for f in scan_text(prefix + "0123456789abcdef_" + body)})
        self.assertIn("S-084", {f["rule"] for f in scan_text(prefix + "local_" + body)})
        # A short body, a long body, a non-hex body, a bare 40-hex
        # string (that is a git commit SHA shape) and a bare mention
        # of the prefix must not trigger it.
        self.assertNotIn("S-084", {f["rule"] for f in scan_text(prefix + body[:-1])})
        self.assertNotIn("S-084", {f["rule"] for f in scan_text(prefix + body + "a")})
        self.assertNotIn("S-084", {f["rule"] for f in scan_text(prefix + "g" * 40)})
        self.assertNotIn("S-084", {f["rule"] for f in scan_text("commit " + body)})
        self.assertNotIn("S-084", {f["rule"] for f in scan_text("tokens start with " + prefix)})

    def test_circleci_api_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # CircleCI personal and project API tokens are CCIPAT_ or
        # CCIPRJ_, a 22 character identifier, an underscore, then
        # exactly 40 lowercase hex characters (CircleCI token-format
        # changelog; LeakWatch detection shape). A personal token
        # acts as its owner against the CircleCI API.
        ident = "Ab3dEf6h" + "Jk9mNp2q" + "Rs5tUv"  # 22 characters
        body = "a1b2c3d4" * 5  # 40 hex characters
        for prefix in ("CCI" + "PAT_", "CCI" + "PRJ_"):
            token = prefix + ident + "_" + body
            self.assertIn("S-085", {f["rule"] for f in scan_text("token = " + token)})
        token = "CCI" + "PAT_" + ident + "_" + body
        # Short identifier, short body, long body, an uppercase hex
        # body and a bare mention of the prefix must not trigger it.
        self.assertNotIn("S-085", {f["rule"] for f in scan_text(token[:13] + token[14:])})
        self.assertNotIn("S-085", {f["rule"] for f in scan_text(token[:-1])})
        self.assertNotIn("S-085", {f["rule"] for f in scan_text(token + "a")})
        self.assertNotIn("S-085", {f["rule"] for f in scan_text(token[:-40] + body.upper())})
        self.assertNotIn("S-085", {f["rule"] for f in scan_text("tokens start with CCI" + "PAT_")})


    def test_supabase_secret_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Supabase secret keys are sb_secret_, a 22 character random
        # part, an underscore, then an 8 character checksum. They
        # replace the legacy service_role key, bypass row level
        # security, and give full access to a project data. The
        # publishable key is public and must not trigger this rule.
        prefix = "sb_" + "secret_"
        random_part = "Ab3dEf6h" + "Jk9mNp2q" + "Rs5tUv"  # 22 characters
        checksum = "a1B2c3D4"  # 8 characters
        key = prefix + random_part + "_" + checksum
        self.assertIn("S-086", {f["rule"] for f in scan_text("key = " + key)})
        # Publishable key, short random part, missing checksum,
        # short checksum, long checksum and a bare mention of the
        # prefix must not trigger it.
        publishable = "sb_" + "publishable_" + random_part + "_" + checksum
        self.assertNotIn("S-086", {f["rule"] for f in scan_text(publishable)})
        self.assertNotIn("S-086", {f["rule"] for f in scan_text(prefix + random_part[:-1] + "_" + checksum)})
        self.assertNotIn("S-086", {f["rule"] for f in scan_text(prefix + random_part)})
        self.assertNotIn("S-086", {f["rule"] for f in scan_text(key[:-1])})
        self.assertNotIn("S-086", {f["rule"] for f in scan_text(key + "a")})
        self.assertNotIn("S-086", {f["rule"] for f in scan_text("keys start with " + prefix)})

    def test_buildkite_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Buildkite documents bkua_ API access tokens, bkct_/bkar_
        # agent tokens, bkpat_/bkps_ portal tokens and short-lived
        # bktx_/bkwi_/bkjat_ forms, all alphanumeric after the
        # prefix; the shortest masked example is 53 characters.
        # A leaked agent token can register a rogue agent that
        # receives jobs and their secrets.
        body = "Ab3dEf6h" * 6 + "Jk9mN"  # 53 characters
        for prefix in ("bk" + "ua_", "bk" + "ct_", "bk" + "pat_"):
            token = prefix + body
            self.assertIn("S-087", {f["rule"] for f in scan_text("token = " + token)})
        # Placeholder, short body, unknown prefix, an underscore
        # splitting the body and a bare mention of the prefix must
        # not trigger it.
        self.assertNotIn("S-087", {f["rule"] for f in scan_text("bk" + "ua_xxx")})
        self.assertNotIn("S-087", {f["rule"] for f in scan_text("bk" + "ua_" + body[:39])})
        self.assertNotIn("S-087", {f["rule"] for f in scan_text("bk" + "zz_" + body)})
        self.assertNotIn("S-087", {f["rule"] for f in scan_text("bk" + "ua_" + body[:20] + "_" + body[20:])})
        self.assertNotIn("S-087", {f["rule"] for f in scan_text("tokens start with bk" + "ua_")})

    def test_hubspot_private_app_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # HubSpot private app tokens look like pat-na1-<uuid> or
        # pat-eu1-<uuid> by data residency region and act as a
        # bearer credential for the whole portal within its scopes.
        uuid_body = "-".join(["a1b2c3d4", "e5f6", "4a7b", "8c9d", "0e1f2a3b4c5d"])
        for region in ("na1", "eu1"):
            token = "pa" + "t-" + region + "-" + uuid_body
            self.assertIn("S-088", {f["rule"] for f in scan_text("token = " + token)})
        # Bare UUID, missing region digit, short UUID segment, extra
        # trailing character and a bare mention of the prefix must
        # not trigger it.
        self.assertNotIn("S-088", {f["rule"] for f in scan_text(uuid_body)})
        self.assertNotIn("S-088", {f["rule"] for f in scan_text("pa" + "t-na-" + uuid_body)})
        self.assertNotIn("S-088", {f["rule"] for f in scan_text("pa" + "t-na1-" + uuid_body[:-1])})
        self.assertNotIn("S-088", {f["rule"] for f in scan_text("pa" + "t-na1-" + uuid_body + "a")})
        self.assertNotIn("S-088", {f["rule"] for f in scan_text("tokens start with pa" + "t-na1-")})

    def test_aws_temporary_access_key_id(self):
        # Key id built dynamically so no fake key sits in the repo.
        # Temporary STS credentials start with ASIA plus 16 uppercase
        # letters/digits (20 chars total), like long-term AKIA keys;
        # S-001 only knows AKIA, so session keys in CI logs slipped past.
        token = "AS" + "IA" + "J7K2M9QX4PZ8R3T6"
        self.assertIn("S-089", {f["rule"] for f in scan_text("aws_access_key_id = " + token)})
        # Short body, lowercase body, extra trailing character, an IAM
        # user identifier prefix (AIDA, not a credential) and a bare
        # mention of the prefix must not trigger it.
        self.assertNotIn("S-089", {f["rule"] for f in scan_text(token[:-1])})
        self.assertNotIn("S-089", {f["rule"] for f in scan_text(token.lower())})
        self.assertNotIn("S-089", {f["rule"] for f in scan_text(token + "A")})
        self.assertNotIn("S-089", {f["rule"] for f in scan_text("AI" + "DA" + token[4:])})
        self.assertNotIn("S-089", {f["rule"] for f in scan_text("temporary keys start with AS" + "IA")})

    def test_cartesia_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Cartesia server-side keys start with sk_car_ plus a run of
        # 20 or more letters, digits, underscores and dashes; the
        # admin form sk_car_admin_ matches the same rule. A holder
        # can generate voice audio billed to the account.
        body = "Ab3dEf6h" + "Ij9kLm2n" + "Op4qRs7t"
        for prefix in ("sk_" + "car_", "sk_" + "car_admin_"):
            token = prefix + body
            self.assertIn("S-090", {f["rule"] for f in scan_text("key = " + token)})
        # Short body, wrong prefix, a placeholder and a bare mention
        # of the prefix must not trigger it.
        self.assertNotIn("S-090", {f["rule"] for f in scan_text("sk_" + "car_" + body[:19])})
        self.assertNotIn("S-090", {f["rule"] for f in scan_text("sk_" + "cat_" + body)})
        self.assertNotIn("S-090", {f["rule"] for f in scan_text("CARTESIA_API_KEY=your_key_here")})
        self.assertNotIn("S-090", {f["rule"] for f in scan_text("keys start with sk_" + "car_")})

    def test_deepgram_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Deepgram keys have no prefix: exactly 40 lowercase hex
        # characters, sent as an Authorization Token header. A
        # holder can run speech services billed to the project.
        # The word deepgram must sit nearby, because a bare
        # 40-character hex string is usually a git commit hash.
        body = "a1b2c3d4" + "e5f60718" + "293a4b5c" + "6d7e8f90" + "a1b2c3d4"
        self.assertEqual(len(body), 40)
        self.assertIn("S-091", {f["rule"] for f in scan_text("DEEPGRAM_API_KEY=" + body)})
        self.assertIn("S-091", {f["rule"] for f in scan_text(body + "  # deepgram project key")})
        # Bare hash, short or long body, non-hex body, placeholder
        # and a bare mention must not trigger it.
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("commit " + body)})
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("DEEPGRAM_API_KEY=" + body[:39])})
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("DEEPGRAM_API_KEY=" + body + "e")})
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("DEEPGRAM_API_KEY=" + "g" + body[1:])})
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("DEEPGRAM_API_KEY=<redacted>")})
        self.assertNotIn("S-091", {f["rule"] for f in scan_text("set your deepgram key in the console")})

    def test_runpod_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # RunPod scoped API keys start with rpa_ followed by a long
        # alphanumeric body. A holder can create pods and call
        # serverless endpoints billed to the account balance.
        body = "Ab3dEf6h" + "Ij9kLm2n" + "Op4qRs7t" + "Uv8wXy1z"
        token = "rp" + "a_" + body
        self.assertIn("S-092", {f["rule"] for f in scan_text("RUNPOD_API_KEY=" + token)})
        # Short body, wrong prefix, a placeholder and a bare mention
        # of the prefix must not trigger it.
        self.assertNotIn("S-092", {f["rule"] for f in scan_text("rp" + "a_" + body[:19])})
        self.assertNotIn("S-092", {f["rule"] for f in scan_text("rp" + "b_" + body)})
        self.assertNotIn("S-092", {f["rule"] for f in scan_text("RUNPOD_API_KEY=your-key-here")})
        self.assertNotIn("S-092", {f["rule"] for f in scan_text("new keys start with rp" + "a_")})

    def test_mistral_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Mistral keys have no prefix: exactly 32 letters and
        # digits, sent as a Bearer token. A holder can run models
        # billed to the workspace. The word mistral must sit
        # nearby, because a bare 32-character string is common.
        body = "Ab3dEf6h" + "Ij9kLm2n" + "Op4qRs7t" + "Uv8wXy1z"
        self.assertEqual(len(body), 32)
        self.assertIn("S-093", {f["rule"] for f in scan_text("MISTRAL_API_KEY=" + body)})
        self.assertIn("S-093", {f["rule"] for f in scan_text(body + "  # mistral workspace key")})
        # Bare value, short or long body, placeholder and a bare
        # mention must not trigger it.
        self.assertNotIn("S-093", {f["rule"] for f in scan_text("value " + body)})
        self.assertNotIn("S-093", {f["rule"] for f in scan_text("MISTRAL_API_KEY=" + body[:31])})
        self.assertNotIn("S-093", {f["rule"] for f in scan_text("MISTRAL_API_KEY=" + body + "A")})
        self.assertNotIn("S-093", {f["rule"] for f in scan_text("MISTRAL_API_KEY=your-key-here")})
        self.assertNotIn("S-093", {f["rule"] for f in scan_text("set your mistral key in the console")})

    def test_trigger_dev_key(self):
        # Keys built dynamically so no fake key sits in the repo.
        # Trigger.dev environment keys are tr_dev_, tr_stg_ or
        # tr_prod_, optionally with sk_, then 20, 24 or 30 letters
        # and digits; a leaked one can trigger tasks and read runs
        # and environment variables. Personal access tokens are
        # tr_pat_ plus 40 or 42 letters and digits.
        body = "Ab3dEf6h" + "Ij9kLm2n" + "Op4qRs7t" + "Uv8wXy"
        self.assertEqual(len(body), 30)
        env_key = "tr_" + "prod_" + body
        self.assertIn("S-094", {f["rule"] for f in scan_text("TRIGGER_SECRET_KEY=" + env_key)})
        self.assertIn("S-094", {f["rule"] for f in scan_text("tr_" + "dev_sk_" + body[:24])})
        self.assertIn("S-094", {f["rule"] for f in scan_text("tr_" + "stg_" + body[:20])})
        self.assertIn("S-094", {f["rule"] for f in scan_text("tr_" + "pat_" + body + body[:12])})
        self.assertIn("S-094", {f["rule"] for f in scan_text("tr_" + "pat_" + body + body[:10])})
        # Preview and build tokens, short or in-between bodies, a
        # placeholder and a bare mention must not trigger it.
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("tr_" + "preview_" + body)})
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("tr_" + "oat_" + body)})
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("tr_" + "prod_" + body[:19])})
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("tr_" + "prod_" + body[:25])})
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("TRIGGER_SECRET_KEY=your-trigger-key-here")})
        self.assertNotIn("S-094", {f["rule"] for f in scan_text("keys start with tr_" + "prod_")})

    def test_deepl_authentication_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # DeepL authentication keys are UUID-shaped. Free keys end
        # in :fx, which is distinctive enough to flag on its own;
        # Pro keys have no suffix, so they are only flagged near
        # the word deepl, because a bare UUID is usually an id.
        # Either form spends the account's translation quota.
        body = "-".join(["a1b2c3d4", "e5f6", "4789", "8abc", "def012345678"])
        self.assertIn("S-095", {f["rule"] for f in scan_text(body + ":fx")})
        self.assertIn("S-095", {f["rule"] for f in scan_text("DEEPL_API_KEY=" + body)})
        self.assertIn("S-095", {f["rule"] for f in scan_text(body + "  # deepl pro key")})
        # A bare UUID, a wrong suffix, a short body, a placeholder
        # and a bare mention must not trigger it.
        self.assertNotIn("S-095", {f["rule"] for f in scan_text("request id " + body)})
        self.assertNotIn("S-095", {f["rule"] for f in scan_text(body + ":zz")})
        self.assertNotIn("S-095", {f["rule"] for f in scan_text("DEEPL_API_KEY=" + body[:-1])})
        self.assertNotIn("S-095", {f["rule"] for f in scan_text("DEEPL_API_KEY=your-deepl-key-here")})
        self.assertNotIn("S-095", {f["rule"] for f in scan_text("free keys end in :fx")})

    def test_sonarqube_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # SonarQube tokens carry a prefix for their type: squ_ for a
        # user token, which acts as its owner, sqp_ for a project
        # analysis token and sqa_ for a global analysis token, each
        # followed by a 40-character body.
        body = "a1b2c3d4" + "e5f60718" + "293a4b5c" + "6d7e8f90" + "a1b2c3d4"
        self.assertEqual(len(body), 40)
        self.assertIn("S-096", {f["rule"] for f in scan_text("SONAR_TOKEN=" + "sq" + "u_" + body)})
        self.assertIn("S-096", {f["rule"] for f in scan_text("sq" + "p_" + body)})
        self.assertIn("S-096", {f["rule"] for f in scan_text("sq" + "a_" + body)})
        # Badge tokens, a short or long body, an older prefix-less
        # token, a placeholder and a bare mention must not trigger it.
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("sq" + "b_" + body)})
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("sq" + "u_" + body[:39])})
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("sq" + "u_" + body + "a")})
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("value " + body)})
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("SONAR_TOKEN=your-sonar-token-here")})
        self.assertNotIn("S-096", {f["rule"] for f in scan_text("user tokens start with sq" + "u_")})

    def test_jwt_bearer_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # A JSON Web Token is three base64url segments joined by
        # dots. The header and payload are JSON objects, so both
        # normally start with eyJ, and a real signature is well
        # over 10 characters. Whoever holds it can act as its
        # subject until it expires, so it is a bearer credential.
        header = "eyJ" + "a1b2c3d4e5f6"
        payload = "eyJ" + "g7h8i9j0k1l2"
        signature = "m3n4o5p6q7r8s9t0"
        token = ".".join([header, payload, signature])
        self.assertIn("S-097", {f["rule"] for f in scan_text("Authorization: Bearer " + token)})
        self.assertIn("S-097", {f["rule"] for f in scan_text(token)})
        # A short signature, a payload that is not a JSON object,
        # a two-segment value, a placeholder and a bare mention
        # must not trigger it.
        self.assertNotIn("S-097", {f["rule"] for f in scan_text(".".join([header, payload, "short"]))})
        self.assertNotIn("S-097", {f["rule"] for f in scan_text(".".join([header, "plainpayload123", signature]))})
        self.assertNotIn("S-097", {f["rule"] for f in scan_text(header + "." + payload)})
        self.assertNotIn("S-097", {f["rule"] for f in scan_text("Authorization: Bearer <your-token>")})
        self.assertNotIn("S-097", {f["rule"] for f in scan_text("JWT segments start with eyJ")})

    def test_braintrust_service_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Braintrust service tokens start with bt-st- and work
        # anywhere an API key is accepted, but they belong to a
        # service account and carry its permission groups, so a
        # leaked one is a CI and backend credential, not a user one.
        body = "a1b2c3d4" + "e5f60718" + "293a4b5c" + "6d7e8f90"
        self.assertEqual(len(body), 32)
        token = "bt" + "-st-" + body
        self.assertIn("S-098", {f["rule"] for f in scan_text("BRAINTRUST_API_KEY=" + token)})
        self.assertIn("S-098", {f["rule"] for f in scan_text(token)})
        # A short body, a placeholder and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-098", {f["rule"] for f in scan_text("bt" + "-st-" + body[:19])})
        self.assertNotIn("S-098", {f["rule"] for f in scan_text("BRAINTRUST_API_KEY=<your-token>")})
        self.assertNotIn("S-098", {f["rule"] for f in scan_text("service tokens start with bt" + "-st-")})

    def test_anthropic_oauth_token(self):
        # Tokens built dynamically so no fake token sits in the repo.
        # Anthropic OAuth tokens from claude setup-token start with
        # sk-ant-oat01- (access) or sk-ant-ort01- (refresh). The
        # refresh token can mint new access tokens, so either one
        # leaking is a real exposure. Body length is not documented,
        # so the rule requires 40 or more URL-safe characters.
        body = "a1b2c3d4" + "e5f60718" + "293a4b5c" + "6d7e8f90" + "a1b2c3d4" + "e5f60718"
        self.assertEqual(len(body), 48)
        access = "sk-ant-" + "oat01-" + body
        refresh = "sk-ant-" + "ort01-" + body
        self.assertIn("S-099", {f["rule"] for f in scan_text("CLAUDE_CODE_OAUTH_TOKEN=" + access)})
        self.assertIn("S-099", {f["rule"] for f in scan_text(refresh)})
        # A short body, an api03 key, a placeholder and a bare
        # mention of the prefix must not trigger it.
        self.assertNotIn("S-099", {f["rule"] for f in scan_text("sk-ant-" + "oat01-" + body[:39])})
        self.assertNotIn("S-099", {f["rule"] for f in scan_text("sk-ant-" + "api03-" + body)})
        self.assertNotIn("S-099", {f["rule"] for f in scan_text("CLAUDE_CODE_OAUTH_TOKEN=<your-token>")})
        self.assertNotIn("S-099", {f["rule"] for f in scan_text("OAuth tokens start with sk-ant-" + "oat01-")})


    def test_clickup_personal_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # ClickUp personal tokens are pk_ plus 8 digits, an underscore
        # and 32 uppercase letters or digits, and act as their owner
        # across their workspaces.
        body = "A1B2C3D4" + "E5F60718" + "293A4B5C" + "6D7E8F90"
        self.assertEqual(len(body), 32)
        token = "pk_" + "12345678" + "_" + body
        self.assertIn("S-100", {f["rule"] for f in scan_text("CLICKUP_TOKEN=" + token)})
        self.assertIn("S-100", {f["rule"] for f in scan_text(token)})
        # A short body, a lowercase body, a Stripe publishable key, a
        # placeholder and a bare mention of the prefix must not
        # trigger it.
        self.assertNotIn("S-100", {f["rule"] for f in scan_text("pk_" + "12345678" + "_" + body[:31])})
        self.assertNotIn("S-100", {f["rule"] for f in scan_text("pk_" + "12345678" + "_" + body.lower())})
        self.assertNotIn("S-100", {f["rule"] for f in scan_text("pk_" + "live_" + body)})
        self.assertNotIn("S-100", {f["rule"] for f in scan_text("CLICKUP_TOKEN=your-token-here")})
        self.assertNotIn("S-100", {f["rule"] for f in scan_text("personal tokens start with pk_")})

    def test_database_connection_string_password(self):
        # URL built dynamically so no fake connection string sits in
        # the repo. A database URI carries the password in plain
        # text, so anyone who finds it can connect as that user.
        password = "a1b2c3d4" + "e5f60718"
        self.assertEqual(len(password), 16)
        url = "postgres" + "://" + "appuser" + ":" + password + "@" + "db.example.com:5432/app"
        self.assertIn("S-101", {f["rule"] for f in scan_text("DATABASE_URL=" + url)})
        mongo = "mongodb+srv" + "://" + "appuser" + ":" + password + "@" + "cluster.example.net/app"
        self.assertIn("S-101", {f["rule"] for f in scan_text(mongo)})
        # Redis URLs often have no username, just a password.
        redis = "redis" + "://" + ":" + password + "@" + "cache.example.com:6379/0"
        self.assertIn("S-101", {f["rule"] for f in scan_text(redis)})
        # A placeholder, an environment variable, no password, a
        # short password and a non-database scheme must not trigger it.
        for clean in (
            "postgres" + "://" + "appuser" + ":" + "password" + "@" + "db.example.com/app",
            "postgres" + "://" + "appuser" + ":" + "${DB_PASSWORD}" + "@" + "db.example.com/app",
            "postgres" + "://" + "appuser" + "@" + "db.example.com/app",
            "postgres" + "://" + "appuser" + ":" + "short" + "@" + "db.example.com/app",
            "https" + "://" + "appuser" + ":" + password + "@" + "example.com/app",
        ):
            self.assertNotIn("S-101", {f["rule"] for f in scan_text(clean)})

    def test_nvidia_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # NVIDIA keys from build.nvidia.com start with nvapi- and
        # authorise calls to NVIDIA-hosted NIM models.
        body = "a1B2c3D4" + "e5F6g7H8" + "i9J0k1L2" + "m3N4o5P6" + "q7R8s9T0"
        self.assertEqual(len(body), 40)
        key = "nvapi" + "-" + body
        self.assertIn("S-102", {f["rule"] for f in scan_text("NVIDIA_API_KEY=" + key)})
        self.assertIn("S-102", {f["rule"] for f in scan_text(key)})
        # A short body, a placeholder and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-102", {f["rule"] for f in scan_text("nvapi" + "-" + body[:31])})
        self.assertNotIn("S-102", {f["rule"] for f in scan_text("NVIDIA_API_KEY=<your-key>")})
        self.assertNotIn("S-102", {f["rule"] for f in scan_text("keys start with nvapi-")})

    def test_brave_search_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Brave Search API keys start with BSA followed by exactly
        # 27 letters, digits, underscores or hyphens, and are sent
        # in the X-Subscription-Token header.
        body = "a1B2c3D4" + "e5F6g7H8" + "i9J0k1L2" + "m3N"
        self.assertEqual(len(body), 27)
        key = "B" + "SA" + body
        self.assertIn("S-103", {f["rule"] for f in scan_text("BRAVE_API_KEY=" + key)})
        self.assertIn("S-103", {f["rule"] for f in scan_text(key)})
        # A short body, a long body, a lowercase prefix, a
        # placeholder and a bare mention of the prefix must not
        # trigger it.
        self.assertNotIn("S-103", {f["rule"] for f in scan_text("B" + "SA" + body[:26])})
        self.assertNotIn("S-103", {f["rule"] for f in scan_text("B" + "SA" + body + "x")})
        self.assertNotIn("S-103", {f["rule"] for f in scan_text("b" + "sa" + body)})
        self.assertNotIn("S-103", {f["rule"] for f in scan_text("BRAVE_API_KEY=your-key-here")})
        self.assertNotIn("S-103", {f["rule"] for f in scan_text("keys start with " + "B" + "SA")})

    def test_huggingface_org_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Hugging Face organisation tokens start with api_org_
        # followed by exactly 34 letters and act for the whole
        # organisation on the Hub. Personal hf_ tokens are S-023.
        body = "aBcDeFgH" + "iJkLmNoP" + "qRsTuVwX" + "yZaBcDeF" + "gH"
        self.assertEqual(len(body), 34)
        token = "api" + "_org_" + body
        self.assertIn("S-104", {f["rule"] for f in scan_text("HF_TOKEN=" + token)})
        self.assertIn("S-104", {f["rule"] for f in scan_text(token)})
        # A short body, a long body, a digit in the body, the old
        # bare api_ form and a bare mention of the prefix must not
        # trigger it.
        self.assertNotIn("S-104", {f["rule"] for f in scan_text("api" + "_org_" + body[:33])})
        self.assertNotIn("S-104", {f["rule"] for f in scan_text("api" + "_org_" + body + "x")})
        self.assertNotIn("S-104", {f["rule"] for f in scan_text("api" + "_org_" + body[:33] + "1")})
        self.assertNotIn("S-104", {f["rule"] for f in scan_text("api_" + body)})
        self.assertNotIn("S-104", {f["rule"] for f in scan_text("tokens start with api_org_")})


    def test_pgp_private_key_block(self):
        # Header built dynamically so no key header sits in the repo.
        # S-004 covers RSA, EC and OpenSSH headers, but a PGP private
        # key block (release and package signing) and a DSA header
        # slip past it. A leaked PGP key allows signature forgery.
        dashes = "-" * 5
        pgp = dashes + "BEGIN PGP PRIVATE KEY BLOCK" + dashes
        dsa = dashes + "BEGIN DSA PRIVATE KEY" + dashes
        self.assertIn("S-105", {f["rule"] for f in scan_text(pgp)})
        self.assertIn("S-105", {f["rule"] for f in scan_text(dsa)})
        # Public keys, signed messages and short dashes are not
        # private keys and must not trigger it.
        public = dashes + "BEGIN PGP PUBLIC KEY BLOCK" + dashes
        message = dashes + "BEGIN PGP MESSAGE" + dashes
        self.assertNotIn("S-105", {f["rule"] for f in scan_text(public)})
        self.assertNotIn("S-105", {f["rule"] for f in scan_text(message)})
        self.assertNotIn("S-105", {f["rule"] for f in scan_text("--BEGIN PGP PRIVATE KEY BLOCK--")})

    def test_apify_api_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Apify personal API tokens start with apify_api_ followed
        # by an alphanumeric body. They are sent as a Bearer token
        # or APIFY_TOKEN and can run Actors billed to the account.
        body = "aB3dE6gH" * 4
        self.assertEqual(len(body), 32)
        token = "apify" + "_api_" + body
        self.assertIn("S-106", {f["rule"] for f in scan_text("APIFY_TOKEN=" + token)})
        self.assertIn("S-106", {f["rule"] for f in scan_text(token)})
        # A short body, an uppercase prefix, a placeholder, the
        # variable name on its own and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-106", {f["rule"] for f in scan_text("apify" + "_api_" + body[:19])})
        self.assertNotIn("S-106", {f["rule"] for f in scan_text("APIFY_API_" + body)})
        self.assertNotIn("S-106", {f["rule"] for f in scan_text("APIFY_TOKEN=your-token-here")})
        self.assertNotIn("S-106", {f["rule"] for f in scan_text("apify_api_token=changeme")})
        self.assertNotIn("S-106", {f["rule"] for f in scan_text("tokens start with apify_api_")})

    def test_e2b_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # E2B API keys start with e2b_ followed by an alphanumeric
        # body. Agents use them to start code sandboxes billed to
        # the account, so a leaked key lets anyone run code at
        # the owner's expense.
        body = "aB3dE6gH" * 5
        self.assertEqual(len(body), 40)
        key = "e2b" + "_" + body
        self.assertIn("S-107", {f["rule"] for f in scan_text("E2B_API_KEY=" + key)})
        self.assertIn("S-107", {f["rule"] for f in scan_text(key)})
        # A short body, an uppercase prefix, a placeholder, the
        # variable name on its own and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-107", {f["rule"] for f in scan_text("e2b" + "_" + body[:19])})
        self.assertNotIn("S-107", {f["rule"] for f in scan_text("E2B_" + body)})
        self.assertNotIn("S-107", {f["rule"] for f in scan_text("E2B_API_KEY=your-key-here")})
        self.assertNotIn("S-107", {f["rule"] for f in scan_text("e2b_api_key=placeholder")})
        self.assertNotIn("S-107", {f["rule"] for f in scan_text("keys start with e2b_")})

    def test_browserbase_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Browserbase API keys start with bb_live_ followed by a
        # URL-safe body. Agents send them in the X-BB-API-Key
        # header to start cloud browser sessions billed to the
        # project, so a leaked key lets anyone browse at the
        # owner's expense.
        body = "aB3dE6gH" * 4
        self.assertEqual(len(body), 32)
        key = "bb" + "_live_" + body
        self.assertIn("S-108", {f["rule"] for f in scan_text("BROWSERBASE_API_KEY=" + key)})
        self.assertIn("S-108", {f["rule"] for f in scan_text(key)})
        # A short body, an uppercase prefix, a placeholder, the
        # variable name on its own and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-108", {f["rule"] for f in scan_text("bb" + "_live_" + body[:19])})
        self.assertNotIn("S-108", {f["rule"] for f in scan_text("BB_LIVE_" + body)})
        self.assertNotIn("S-108", {f["rule"] for f in scan_text("BROWSERBASE_API_KEY=your-key-here")})
        self.assertNotIn("S-108", {f["rule"] for f in scan_text("browserbase_api_key=placeholder")})
        self.assertNotIn("S-108", {f["rule"] for f in scan_text("keys start with bb_live_")})

    def test_composio_api_key(self):
        # Keys built dynamically so no fake key sits in the repo.
        # Composio issues project keys (ak_ plus 20 URL-safe
        # characters), organisation keys (oak_ plus 20) and user
        # keys (uak_ plus 43). A project key has full access to
        # one project and its connected accounts, an organisation
        # key reaches every project, and a user key acts as that
        # member, so agents holding one can act in connected apps.
        body20 = "aB3dE6gH" * 2 + "aB3d"
        body43 = "aB3dE6gH" * 5 + "aB3"
        self.assertEqual(len(body20), 20)
        self.assertEqual(len(body43), 43)
        for prefix, body in (("ak", body20), ("oak", body20), ("uak", body43)):
            key = prefix + "_" + body
            self.assertIn("S-109", {f["rule"] for f in scan_text("COMPOSIO_API_KEY=" + key)})
            self.assertIn("S-109", {f["rule"] for f in scan_text(key)})
        # A short body, a long body, an uppercase prefix, a
        # placeholder and a bare mention of a prefix must not
        # trigger it.
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("ak" + "_" + body20[:19])})
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("ak" + "_" + body20 + "x")})
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("uak" + "_" + body43[:42])})
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("AK_" + body20)})
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("COMPOSIO_API_KEY=ak_your_key_here")})
        self.assertNotIn("S-109", {f["rule"] for f in scan_text("keys start with ak_")})

    def test_daytona_api_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Daytona issues API keys with a dtn_ prefix, scoped to one
        # organisation with per-resource permissions such as
        # write:sandboxes and delete:sandboxes, sent as a bearer
        # token to run agent sandboxes billed to the organisation.
        # Body length is undocumented, so the rule requires 20 or
        # more URL-safe characters. The dtns_ placeholder Daytona
        # puts inside a sandbox in place of a stored secret is not
        # a real key and must not trigger it.
        body = "aB3dE6gH" * 4
        key = "dtn" + "_" + body
        self.assertIn("S-110", {f["rule"] for f in scan_text("DAYTONA_API_KEY=" + key)})
        self.assertIn("S-110", {f["rule"] for f in scan_text(key)})
        # A short body, an uppercase prefix, the in-sandbox secret
        # placeholder, a placeholder value and a bare mention of
        # the prefix must not trigger it.
        self.assertNotIn("S-110", {f["rule"] for f in scan_text("dtn" + "_" + body[:19])})
        self.assertNotIn("S-110", {f["rule"] for f in scan_text("DTN_" + body)})
        self.assertNotIn("S-110", {f["rule"] for f in scan_text("dtns" + "_" + body)})
        self.assertNotIn("S-110", {f["rule"] for f in scan_text("DAYTONA_API_KEY=dtn_your_key_here")})
        self.assertNotIn("S-110", {f["rule"] for f in scan_text("keys start with dtn_")})

    def test_modal_token_secret(self):
        # Key built dynamically so no fake key sits in the repo.
        # Modal issues a token id (ak- prefix) and a token secret
        # (as- prefix) as a pair, kept in MODAL_TOKEN_ID and
        # MODAL_TOKEN_SECRET or in .modal.toml. The secret is shown
        # once and, with the id, can run serverless functions and
        # sandboxes billed to the workspace. Body length is
        # undocumented, so the rule requires 20 or more
        # alphanumeric characters. The ak- token id on its own is
        # not secret and must not trigger it.
        body = "aB3dE6gH" * 4
        key = "as" + "-" + body
        self.assertIn("S-111", {f["rule"] for f in scan_text("MODAL_TOKEN_SECRET=" + key)})
        self.assertIn("S-111", {f["rule"] for f in scan_text(key)})
        # A short body, an uppercase prefix, the token id, a
        # placeholder value and a bare mention of the prefix must
        # not trigger it.
        self.assertNotIn("S-111", {f["rule"] for f in scan_text("as" + "-" + body[:19])})
        self.assertNotIn("S-111", {f["rule"] for f in scan_text("AS-" + body)})
        self.assertNotIn("S-111", {f["rule"] for f in scan_text("ak" + "-" + body)})
        self.assertNotIn("S-111", {f["rule"] for f in scan_text("MODAL_TOKEN_SECRET=as-your-token-secret")})
        self.assertNotIn("S-111", {f["rule"] for f in scan_text("secrets start with as-")})

    def test_azure_account_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # Azure storage and Cosmos DB account keys are 512-bit
        # values written as 86 base64 characters plus == padding,
        # carried in an AccountKey field of a connection string.
        # The field name is required: a bare 88-character base64
        # string could be any encoded data.
        body = "aB3dE6gH" * 10 + "aB3dE6"
        assert len(body) == 86
        key = body + "=="
        conn = "DefaultEndpointsProtocol=https;AccountName=demo;Account" + "Key=" + key
        self.assertIn("S-112", {f["rule"] for f in scan_text(conn)})
        self.assertIn("S-112", {f["rule"] for f in scan_text("SharedAccess" + "Key=" + key)})
        # A short body, missing padding, the bare value with no
        # field name and a placeholder must not trigger it.
        self.assertNotIn("S-112", {f["rule"] for f in scan_text("Account" + "Key=" + body[:85] + "==")})
        self.assertNotIn("S-112", {f["rule"] for f in scan_text("Account" + "Key=" + body)})
        self.assertNotIn("S-112", {f["rule"] for f in scan_text(key)})
        self.assertNotIn("S-112", {f["rule"] for f in scan_text("Account" + "Key=myAccountKey")})

    def test_square_oauth_application_secret(self):
        # Key built dynamically so no fake key sits in the repo.
        # Square OAuth application secrets use the sq0csp- prefix
        # plus exactly 43 URL-safe characters. With the application
        # id, a leaked secret can refresh or revoke seller OAuth
        # tokens and impersonate the application to Square.
        # S-026 covers the sq0atp- access token only.
        body = "aB3dE6gH" * 5 + "aB3"
        assert len(body) == 43
        key = "sq0" + "csp-" + body
        self.assertIn("S-113", {f["rule"] for f in scan_text(key)})
        self.assertIn("S-113", {f["rule"] for f in scan_text("SQUARE_APPLICATION_SECRET=" + key)})
        # A short or long body, an uppercase prefix, the access
        # token form, a placeholder and a bare mention of the
        # prefix must not trigger it.
        self.assertNotIn("S-113", {f["rule"] for f in scan_text("sq0" + "csp-" + body[:42])})
        self.assertNotIn("S-113", {f["rule"] for f in scan_text(key + "x")})
        self.assertNotIn("S-113", {f["rule"] for f in scan_text("SQ0CSP-" + body)})
        self.assertNotIn("S-113", {f["rule"] for f in scan_text("sq0" + "atp-" + body[:22])})
        self.assertNotIn("S-113", {f["rule"] for f in scan_text("SQUARE_APPLICATION_SECRET=your-secret-here")})
        self.assertNotIn("S-113", {f["rule"] for f in scan_text("secrets start with sq0csp-")})

    def test_mapbox_secret_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Mapbox secret tokens start sk. followed by a base64url
        # payload (eyJ...) and a signature segment. They can carry
        # write scopes (uploads, datasets, styles) and belong on
        # servers only, unlike public pk. tokens. S-097 needs two
        # eyJ segments, so it misses this single-payload form.
        payload = "eyJ" + "aB3dE6gH" * 6
        sig = "xY9z" * 6
        token = "sk" + "." + payload + "." + sig
        self.assertIn("S-114", {f["rule"] for f in scan_text(token)})
        self.assertIn("S-114", {f["rule"] for f in scan_text("MAPBOX_SECRET_TOKEN=" + token)})
        # The public pk. form, a short payload, a missing signature
        # segment and a placeholder must not trigger it.
        self.assertNotIn("S-114", {f["rule"] for f in scan_text("pk" + "." + payload + "." + sig)})
        self.assertNotIn("S-114", {f["rule"] for f in scan_text("sk" + ".eyJshort." + sig)})
        self.assertNotIn("S-114", {f["rule"] for f in scan_text("sk" + "." + payload)})
        self.assertNotIn("S-114", {f["rule"] for f in scan_text("MAPBOX_SECRET_TOKEN=sk.your-token-here")})

    def test_contentful_management_token(self):
        # Token built dynamically so no fake token sits in the repo.
        # Contentful personal access tokens for the Content Management
        # API start with CFPAT- and act with the owner's roles in every
        # space they can open, so the holder can publish, change or
        # delete entries and assets. Delivery and preview tokens have
        # no such prefix and are a different credential type.
        body = "aB3dE6gH" * 6
        token = "CFPAT" + "-" + body
        self.assertIn("S-115", {f["rule"] for f in scan_text(token)})
        self.assertIn("S-115", {f["rule"] for f in scan_text("CONTENTFUL_MANAGEMENT_TOKEN=" + token)})
        # A short body, the lowercase prefix, a bare delivery-style
        # value and a placeholder must not trigger it.
        self.assertNotIn("S-115", {f["rule"] for f in scan_text("CFPAT" + "-" + body[:19])})
        self.assertNotIn("S-115", {f["rule"] for f in scan_text("cfpat-" + body)})
        self.assertNotIn("S-115", {f["rule"] for f in scan_text(body)})
        self.assertNotIn("S-115", {f["rule"] for f in scan_text("CONTENTFUL_MANAGEMENT_TOKEN=CFPAT-your-token-here")})

    def test_launchdarkly_sdk_key(self):
        # Key built dynamically so no fake key sits in the repo.
        # LaunchDarkly server-side SDK keys start with sdk- followed
        # by a UUID-shaped body and must be kept secret: they read the
        # full flag ruleset for one environment, including targeting
        # rules. Mobile keys (mob-) and client-side IDs are public by
        # design and are deliberately not matched.
        body = "-".join(["a1b2c3d4", "e5f6", "7890", "abcd", "ef1234567890"])
        key = "sdk" + "-" + body
        self.assertIn("S-116", {f["rule"] for f in scan_text(key)})
        self.assertIn("S-116", {f["rule"] for f in scan_text("LD_SDK_KEY=" + key)})
        # The public mobile form, a bare UUID, a truncated body and a
        # placeholder must not trigger it.
        self.assertNotIn("S-116", {f["rule"] for f in scan_text("mob" + "-" + body)})
        self.assertNotIn("S-116", {f["rule"] for f in scan_text(body)})
        self.assertNotIn("S-116", {f["rule"] for f in scan_text(key[:-1])})
        self.assertNotIn("S-116", {f["rule"] for f in scan_text("LD_SDK_KEY=sdk-xxxx")})

    def test_planetscale_oauth_token_and_database_password(self):
        # Values built dynamically so no fake credential sits in the repo.
        # PlanetScale OAuth tokens act with the user's rights against
        # the API, and database passwords give direct access to one
        # branch. Both are the prefix plus 32 to 64 letters, digits,
        # underscores, equals signs, dots or dashes. S-047 covers the
        # pscale_tkn_ service token only, so these slipped past.
        body = "aB3dE6gH" * 5
        for kind in ("oauth", "pw"):
            value = "pscale_" + kind + "_" + body
            self.assertIn("S-117", {f["rule"] for f in scan_text(value)})
        # A short body, an overlong body, the service-token form and a
        # bare prefix mention must not trigger this rule.
        self.assertNotIn("S-117", {f["rule"] for f in scan_text("pscale_pw_" + body[:31])})
        self.assertNotIn("S-117", {f["rule"] for f in scan_text("pscale_oauth_" + body + "x" * 25)})
        self.assertNotIn("S-117", {f["rule"] for f in scan_text("pscale_tkn_" + body)})
        self.assertNotIn("S-117", {f["rule"] for f in scan_text("passwords start with pscale_pw_")})

    def test_gitbook_token(self):
        # Values built dynamically so no fake token sits in the repo.
        # GitBook personal API tokens are gb_api_ plus 40 alphanumeric
        # characters and act with the owner's access across their
        # organisations. OAuth access and refresh tokens and SCIM
        # tokens use gb_oauth_atok_, gb_oauth_rtok_ and gb_scim_ plus
        # 43 base64url characters. No earlier rule covered any of them.
        body40 = "aB3dE6gH" * 5
        body43 = body40 + "xY9"
        personal = "gb_" + "api_" + body40
        self.assertIn("S-118", {f["rule"] for f in scan_text(personal)})
        for kind in ("oauth_atok", "oauth_rtok", "scim"):
            value = "gb_" + kind + "_" + body43
            self.assertIn("S-118", {f["rule"] for f in scan_text(value)})
        # A short body, an overlong body, a bare prefix mention and a
        # placeholder must not trigger this rule.
        self.assertNotIn("S-118", {f["rule"] for f in scan_text("gb_" + "api_" + body40[:39])})
        self.assertNotIn("S-118", {f["rule"] for f in scan_text(personal + "x")})
        self.assertNotIn("S-118", {f["rule"] for f in scan_text("gb_" + "scim_" + body43[:42])})
        self.assertNotIn("S-118", {f["rule"] for f in scan_text("tokens start with gb_api_")})
        self.assertNotIn("S-118", {f["rule"] for f in scan_text("GITBOOK_TOKEN=gb_api_xxxx")})

    def test_paddle_api_key(self):
        # Values built dynamically so no fake key sits in the repo.
        # Paddle documents its API keys as 69 characters:
        # pdl_live_apikey_ or pdl_sdbx_apikey_, then 26 lowercase
        # alphanumeric characters, 22 alphanumeric characters and a
        # 3-character version and checksum segment. The key carries
        # granular entity read and write permissions for the billing
        # account. Client-side tokens are a separate credential and
        # do not carry the apikey segment. No earlier rule covered it.
        body = "_".join(["a1" * 13, "bB2" * 7 + "c", "AQO"])
        for env in ("live", "sdbx"):
            value = "pdl_" + env + "_apikey_" + body
            self.assertEqual(len(value), 69)
            self.assertIn("S-119", {f["rule"] for f in scan_text(value)})
        live = "pdl_live_apikey_" + body
        # A truncated key, an overlong key, a missing apikey segment,
        # an uppercase identifier segment and a bare prefix mention
        # must not trigger this rule.
        self.assertNotIn("S-119", {f["rule"] for f in scan_text(live[:-1])})
        self.assertNotIn("S-119", {f["rule"] for f in scan_text(live + "x")})
        self.assertNotIn("S-119", {f["rule"] for f in scan_text("pdl_live_" + body)})
        self.assertNotIn("S-119", {f["rule"] for f in scan_text(live.replace("a1" * 13, "A1" * 13))})
        self.assertNotIn("S-119", {f["rule"] for f in scan_text("keys start with pdl_live_apikey_")})

    def test_inngest_signing_key(self):
        # Values built dynamically so no fake key sits in the repo.
        # Inngest documents signing keys as secret pre-shared keys
        # unique to each environment, beginning with signkey- (for
        # example signkey-prod- or signkey-branch-) followed by a
        # hex body; SDKs hex-decode that body to verify request
        # signatures, and the same key works as a bearer <redacted>
        # for the Inngest REST API. No earlier rule covered it.
        body = "a1b2c3d4" * 8
        for env in ("prod-", "branch-", "staging-", ""):
            value = "signkey-" + env + body
            self.assertIn("S-120", {f["rule"] for f in scan_text(value)})
        prod = "signkey-prod-" + body
        # A short body, a non-hex body, an uppercase body and a
        # bare prefix mention must not trigger this rule.
        self.assertNotIn("S-120", {f["rule"] for f in scan_text("signkey-prod-" + body[:31])})
        self.assertNotIn("S-120", {f["rule"] for f in scan_text(prod + "g")})
        self.assertNotIn("S-120", {f["rule"] for f in scan_text("signkey-prod-" + body.upper())})
        self.assertNotIn("S-120", {f["rule"] for f in scan_text("keys start with signkey-prod-")})


    def test_sentry_organization_auth_token(self):
        # Values built dynamically so no fake token sits in the repo.
        # Sentry documents organization auth tokens as sntrys_ plus
        # a base64 payload (which carries the organisation slug, so
        # total length varies, roughly 180 to 250 characters), an
        # underscore, then a 43-character secret suffix. The token
        # is bound to one organisation with a fixed CI permission
        # set for source map uploads, releases and code mappings,
        # and is shown only once. S-037 covers personal sntryu_
        # tokens only. A Sentry DSN is not a secret and must not
        # be flagged by this rule.
        payload = "eyJ" + "aB1+" * 30
        suffix = "cD2/" * 10 + "eF3"
        value = "sntrys_" + payload + "_" + suffix
        self.assertEqual(len(suffix), 43)
        self.assertIn("S-121", {f["rule"] for f in scan_text(value)})
        # A short payload, a missing suffix separator, a short or
        # overlong suffix, a bare prefix mention and a public DSN
        # must not trigger this rule.
        self.assertNotIn("S-121", {f["rule"] for f in scan_text("sntrys_" + payload[:59] + "_" + suffix)})
        self.assertNotIn("S-121", {f["rule"] for f in scan_text("sntrys_" + payload + suffix)})
        self.assertNotIn("S-121", {f["rule"] for f in scan_text(value[:-1])})
        self.assertNotIn("S-121", {f["rule"] for f in scan_text(value + "x")})
        self.assertNotIn("S-121", {f["rule"] for f in scan_text("tokens start with sntrys_")})
        self.assertNotIn("S-121", {f["rule"] for f in scan_text("https://abc123@o0.ingest.sentry.io/123")})

    def test_polar_access_token(self):
        # Values built dynamically so no fake token sits in the repo.
        # Polar documents organization access tokens as polar_oat_
        # plus a long URL-safe body, scoped to one organization for
        # products, checkouts, orders, subscriptions, customers and
        # webhooks, and OAuth access tokens as polar_at_u_ (user)
        # and polar_at_o_ (organization). Customer session tokens
        # (polar_cst_) are issued to a customer for the portal API
        # and are not flagged by this rule.
        body = "aB1_-" * 8
        for prefix in ("polar_oat_", "polar_at_u_", "polar_at_o_"):
            self.assertIn("S-122", {f["rule"] for f in scan_text(prefix + body)})
        self.assertNotIn("S-122", {f["rule"] for f in scan_text("polar_oat_" + body[:19])})
        self.assertNotIn("S-122", {f["rule"] for f in scan_text("polar_oat_" + "a" * 101)})
        self.assertNotIn("S-122", {f["rule"] for f in scan_text("polar_oat_xxx")})
        self.assertNotIn("S-122", {f["rule"] for f in scan_text("tokens start with polar_oat_")})
        self.assertNotIn("S-122", {f["rule"] for f in scan_text("polar_cst_" + body)})

    def test_render_api_key(self):
        # Value built dynamically so no fake key sits in the repo.
        # Render API keys start with rnd_ and are shown only once;
        # they never expire and grant full access to their workspace
        # with no scope restrictions. The body length is not
        # documented, so the rule requires 20 or more letters or
        # digits. The separate rnd_cli_ login token, which expires
        # periodically, is not flagged by this rule.
        body = "aB1" * 10
        self.assertIn("S-123", {f["rule"] for f in scan_text("rnd_" + body)})
        self.assertNotIn("S-123", {f["rule"] for f in scan_text("rnd_" + body[:19])})
        self.assertNotIn("S-123", {f["rule"] for f in scan_text("rnd_xxx")})
        self.assertNotIn("S-123", {f["rule"] for f in scan_text("keys start with rnd_")})
        self.assertNotIn("S-123", {f["rule"] for f in scan_text("rnd_cli_" + body)})

    def test_convex_deploy_key(self):
        # Convex deploy keys name the target then a pipe then a long
        # base64 payload starting eyJ: prod:/dev: name one deployment,
        # preview:/project: name a team and project. A prod key can
        # deploy code to the live backend, a project token controls
        # the whole project. The bare prod:<deployment> marker used
        # by CONVEX_DEPLOYMENT carries no secret and is not flagged,
        # and neither is a placeholder after the pipe.
        body = "aB1" * 12
        for prefix in ("prod:qualified-jaguar-123", "dev:joyful-jaguar-123",
                       "preview:team-slug:project-slug",
                       "project:team-slug:project-slug"):
            self.assertIn("S-124", {f["rule"] for f in scan_text(prefix + "|eyJ" + body)})
        self.assertNotIn("S-124", {f["rule"] for f in scan_text("CONVEX_DEPLOYMENT=prod:qualified-jaguar-123")})
        self.assertNotIn("S-124", {f["rule"] for f in scan_text("prod:your-deployment|your-key")})
        self.assertNotIn("S-124", {f["rule"] for f in scan_text("prod:qualified-jaguar-123|eyJ" + body[:10])})
        self.assertNotIn("S-124", {f["rule"] for f in scan_text("deploy keys start with prod:")})

    def test_leaky_example_is_flagged(self):
        rules = {f["rule"] for f in scan_path("examples/leaky.env")}
        self.assertIn("S-001", rules)
        self.assertIn("S-003", rules)
        self.assertIn("S-009", rules)
        # S-010 is covered by test_google_api_key; the Google key line was
        # removed from leaky.env because GitHub secret scanning flagged it.

    def test_scan_path_exclude_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vendor").mkdir()
            (root / "vendor" / "third_party.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
            (root / "docs").mkdir()
            (root / "docs" / "note.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
            (root / "real.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
            # No --exclude: vendor is scanned.
            self.assertTrue(any("vendor" in f["file"] for f in scan_path(root)))
            # Excluded: vendor findings disappear, the rest stay.
            findings = scan_path(root, exclude={"vendor"})
            self.assertTrue(findings, "real.env and docs/note.env should still be scanned")
            self.assertTrue(all("vendor" not in f["file"] for f in findings))
            self.assertEqual({Path(f["file"]).name for f in findings}, {"real.env", "note.env"})
            # Multiple excludes work together.
            findings2 = scan_path(root, exclude={"vendor", "docs"})
            self.assertTrue(all(f["file"].endswith("real.env") for f in findings2))

if __name__ == "__main__":
    unittest.main()

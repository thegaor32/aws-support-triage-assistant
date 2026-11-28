# AWS Support Ticket Triage Assistant

A serverless API that reads an AWS support ticket, masks secrets and personal data, and uses Claude (an LLM) to return a structured triage: category, severity (SEV1 to SEV4), likely causes, next steps from an internal runbook, whether a human is needed, and a draft reply to the customer.

## Architecture

```
Web page / script
      |  POST /triage  {"ticket": "..."}
      v
Amazon API Gateway (HTTP API)  -- CORS, throttled to 2 req/s, burst 5
      |
      v
AWS Lambda (Python 3.12)
  1. Masks AWS access keys, secret keys, emails and phone numbers (regex) BEFORE the model sees the text
  2. Sends the ticket + a 9-entry internal runbook + severity rules to Claude Haiku 4.5
  3. Forces the answer into a strict JSON schema (structured outputs)
  4. Logs latency, tokens and redaction count to CloudWatch
      |
      v
JSON: category, severity, summary, likely_causes, next_steps, runbook_id, needs_human, draft_reply
```

- **API key handling:** the model API key is stored as a `SecureString` in AWS Systems Manager Parameter Store (KMS-encrypted). The Lambda's IAM role can read only that one parameter. No secrets in code.
- **Provider switch:** an environment variable (`PROVIDER=anthropic` or `bedrock`) picks whether Claude is called through Anthropic's API or Amazon Bedrock, with no code change. The project was built for Bedrock, but new AWS accounts start with a Bedrock token quota of 0 (confirmed with AWS Support), so results below were measured through Anthropic's API using the same model. Bedrock results will be added when the quota is granted.

## Results

Measured on 30 hand-labeled tickets (`tickets.json`) covering EC2, S3, IAM, Lambda, RDS, billing, VPC, security incidents and off-topic requests, using `evaluate.py` against the live API.

| | Run 1 (prompt v1) | Run 2 (prompt v2) |
| --- | --- | --- |
| Category accuracy | 29/30 (97%) | 28/30 (93%) |
| Severity exact match | 24/30 (80%) | 29/30 (97%) |
| Severity within 1 level | 30/30 (100%) | 30/30 (100%) |
| Fully correct (category + severity) | 23/30 (77%) | 27/30 (90%) |
| Average time per ticket | 5.4 s | 6.1 s |
| Cost per ticket | $0.0032 | $0.0036 |

**Manual baseline:** triaging 5 of these tickets by hand (category, severity, next steps and a reply) took 3:17 on average, with 5/5 categories and 4/5 severities correct. The tool takes about 6 seconds per ticket.

**What changed between runs:** in run 1, 5 of the 6 severity misses were over-escalations (for example, a single developer's test bucket rated SEV2). Prompt v2 rewrote the severity rules to be explicit and ordered (see `prompt-history/`). Severity accuracy rose from 80% to 97%, but a new category rule ("questions about a service belong to that service's category") was too broad and misfiled a certification-study question as IAM. Tuning stopped at v2 to avoid overfitting to the 30-ticket test set; the next step is a fresh held-out ticket set.

**Secret masking:** the test ticket containing a fake access key and an email address returned `redactions: 2`. One finding: a partially obscured key (for example `AKIAIOSF••••`) is not matched by the regex, so a production version would add a looser second check.

## Files

| File | Purpose |
| --- | --- |
| `lambda_function.py` | Lambda handler: masking, runbook, prompt, schema, provider switch |
| `tickets.json` | 30 labeled test tickets |
| `evaluate.py` | Sends every ticket to the API and reports accuracy, latency and cost (no AWS credentials needed) |
| `index.html` | One-page web form for trying the API (set `API_URL` first; serve it with `python -m http.server`, not by double-clicking, or CORS blocks it) |
| `prompt-history/` | Severity rules from prompt v1 and v2 |

## Setup (console)

1. Lambda layer with the `anthropic` Python SDK (1.17.0, `[bedrock]` extra) for Python 3.12 x86_64.
2. Lambda `triage-assistant`: Python 3.12, 512 MB, 60 s timeout, env vars `PROVIDER`, `MODEL_ID`.
3. SSM parameter `/triage/anthropic-api-key` (SecureString); IAM inline policy allowing `ssm:GetParameter` on that parameter and `kms:Decrypt` via SSM.
4. API Gateway HTTP API: `POST /triage` -> Lambda, CORS for POST + `content-type`, throttling 2 rps / burst 5.
5. `python evaluate.py https://<api-id>.execute-api.us-east-1.amazonaws.com/triage`

## Next

- Terraform for all resources, Checkov scan, GitHub Actions deploy with OIDC
- Switch to Amazon Bedrock once quota is granted and re-run the evaluation
- Held-out ticket set to check prompt v2 generalizes

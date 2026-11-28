"""
AI Cloud Support Triage Assistant
Reads an AWS support ticket, masks secrets/PII, asks Claude (Anthropic API or Amazon Bedrock)
to triage it against a small internal runbook, and returns structured JSON.
"""
import json
import os
import re
import time

import boto3
from anthropic import Anthropic, AnthropicBedrockMantle

# PROVIDER picks where Claude runs:
#   "anthropic" = Anthropic's own API (API key kept in SSM Parameter Store, never in code)
#   "bedrock"   = Amazon Bedrock (uses the Lambda's IAM role, no key needed)
PROVIDER = os.environ.get("PROVIDER", "anthropic")
REGION = os.environ.get("AWS_REGION", "us-east-1")
KEY_PARAM = os.environ.get("KEY_PARAM", "/triage/anthropic-api-key")
MAX_TICKET_CHARS = 4000

if PROVIDER == "bedrock":
    MODEL_ID = os.environ.get("MODEL_ID", "anthropic.claude-haiku-4-5")
    client = AnthropicBedrockMantle(aws_region=REGION)
else:
    MODEL_ID = os.environ.get("MODEL_ID", "claude-haiku-4-5")
    # Read the API key once, when the Lambda starts. WithDecryption unlocks the SecureString.
    api_key = boto3.client("ssm").get_parameter(Name=KEY_PARAM, WithDecryption=True)["Parameter"]["Value"]
    client = Anthropic(api_key=api_key)

# ---------- 1. Small internal runbook the model must ground its answer in ----------
RUNBOOK = """
RB-01 EC2_CONNECTIVITY: Can't SSH/RDP or reach a web server on EC2.
  Check: instance state + status checks, security group inbound rule for the port and source IP,
  network ACL, route table has 0.0.0.0/0 -> internet gateway, instance has a public IP,
  OS firewall, correct key pair / username. Use EC2 Instance Connect or Session Manager to get in.
RB-02 S3_ACCESS: AccessDenied / 403 on S3.
  Check: IAM policy allows s3:GetObject/PutObject on the right ARN (bucket vs bucket/*),
  bucket policy explicit Deny, Block Public Access, KMS key policy if SSE-KMS, object owner.
RB-03 IAM_PERMISSIONS: "not authorized to perform" errors.
  Check: the exact action and resource in the error, identity-based policy, permissions boundary,
  SCPs, session policies, trust policy (for AssumeRole), use IAM Policy Simulator and CloudTrail.
RB-04 LAMBDA_ERRORS: Lambda timeouts, errors, throttles.
  Check: CloudWatch Logs for the stack trace, timeout and memory settings, handler name,
  missing layer/dependency, execution role permissions, concurrency/throttle metrics, VPC NAT for internet.
RB-05 RDS_DATABASE: Can't connect to RDS, slow queries, storage full.
  Check: security group allows the DB port from the app, publicly accessible setting, subnet group,
  endpoint/port, credentials, CPU/FreeStorageSpace/connections metrics, Performance Insights.
RB-06 BILLING: Unexpected charges, budget alerts, free tier.
  Check: Cost Explorer by service and region, running resources in all regions, NAT gateways,
  Elastic IPs not attached, EBS snapshots, set AWS Budgets alerts.
RB-07 NETWORKING_VPC: VPC peering, NAT, DNS, load balancer health checks.
  Check: route tables on both sides, overlapping CIDRs, NAT in a public subnet, DNS hostnames/resolution,
  target group health check path and port, security groups between ALB and targets.
RB-08 SECURITY_INCIDENT: Leaked access keys, unknown resources, GuardDuty findings, crypto mining.
  Act first: deactivate the exposed key, isolate the instance, preserve evidence (snapshots),
  review CloudTrail, rotate credentials, open an AWS Support case. Always SEV1 or SEV2.
RB-09 OTHER: Anything not covered above. Route to a human with a clear summary.

Severity rules (apply in this order, pick the FIRST that fits):
  SEV4 = a question, how-to, concept explanation, or feature request. Nothing is broken.
  SEV1 = production down for many users, data loss, or CONFIRMED attacker activity
         (resources the customer didn't create, data taken, attacker actions seen in logs).
  SEV2 = production degraded or a critical feature broken with no easy workaround, OR a
         possible security exposure where no attacker activity has been confirmed yet.
  SEV3 = dev/test/non-production, one user or one script affected, a cost question,
         or a workaround exists. A problem that only blocks one person is SEV3, not SEV2.
  If the ticket is too vague to judge impact, use SEV3 and set needs_human to true.

Category rules:
  A general question about a service goes in that service's category (an IAM concept question
  is IAM_PERMISSIONS), not OTHER. Use OTHER only when no runbook entry fits.
"""

SYSTEM_PROMPT = f"""You are a Tier-1 AWS cloud support engineer triaging incoming customer tickets.
Use ONLY the runbook below to choose the category and next steps. Do not invent AWS features.
If the ticket is unclear, pick the closest category, set needs_human to true, and say what info is missing.
Secrets and emails in tickets are already masked as [REDACTED_...]; never ask the customer to send secrets.

{RUNBOOK}"""

CATEGORIES = ["EC2_CONNECTIVITY", "S3_ACCESS", "IAM_PERMISSIONS", "LAMBDA_ERRORS",
              "RDS_DATABASE", "BILLING", "NETWORKING_VPC", "SECURITY_INCIDENT", "OTHER"]

TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "enum": CATEGORIES},
        "severity": {"type": "string", "enum": ["SEV1", "SEV2", "SEV3", "SEV4"]},
        "summary": {"type": "string"},
        "likely_causes": {"type": "array", "items": {"type": "string"}},
        "next_steps": {"type": "array", "items": {"type": "string"}},
        "runbook_id": {"type": "string"},
        "needs_human": {"type": "boolean"},
        "draft_reply": {"type": "string"},
    },
    "required": ["category", "severity", "summary", "likely_causes", "next_steps",
                 "runbook_id", "needs_human", "draft_reply"],
    "additionalProperties": False,
}

# Newer Claude models accept an "effort" setting (low = faster, cheaper). Haiku 4.5 does not.
OUTPUT_CONFIG = {"format": {"type": "json_schema", "schema": TRIAGE_SCHEMA}}
if "haiku-4-5" not in MODEL_ID:
    OUTPUT_CONFIG["effort"] = "low"

# ---------- 2. Mask secrets and PII before anything leaves our code ----------
MASKS = [
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_ACCESS_KEY]"),
    (re.compile(r"(?i)(aws_secret_access_key|secret)[\s:=\"']+[A-Za-z0-9/+=]{40}"), r"\1 [REDACTED_SECRET]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b"), "[REDACTED_PHONE]"),
]


def mask(text):
    count = 0
    for pattern, replacement in MASKS:
        text, n = pattern.subn(replacement, text)
        count += n
    return text, count


def response(status, body):
    return {"statusCode": status, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}


# ---------- 3. Lambda entry point ----------
def lambda_handler(event, context):
    # Works for API Gateway (body is a JSON string) and for the Lambda console Test button
    if isinstance(event.get("body"), str):
        try:
            payload = json.loads(event["body"])
        except json.JSONDecodeError:
            return response(400, {"error": "Body must be JSON like {\"ticket\": \"...\"}"})
    else:
        payload = event

    ticket = str(payload.get("ticket", "")).strip()
    if not ticket:
        return response(400, {"error": "Missing 'ticket'"})
    if len(ticket) > MAX_TICKET_CHARS:
        return response(400, {"error": f"Ticket longer than {MAX_TICKET_CHARS} characters"})

    clean_ticket, redactions = mask(ticket)
    start = time.time()
    try:
        msg = client.messages.create(
            model=MODEL_ID,
            max_tokens=2000,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": f"Triage this ticket:\n\n{clean_ticket}"}],
            output_config=OUTPUT_CONFIG,
        )
    except Exception as e:  # model or permission error -> hand to a human
        print(json.dumps({"error": str(e)}))
        return response(502, {"error": "Model call failed", "needs_human": True, "detail": str(e)})
    latency = round(time.time() - start, 2)

    if msg.stop_reason == "refusal":
        result = {"category": "OTHER", "severity": "SEV3", "needs_human": True,
                  "summary": "Model declined to triage this ticket.", "likely_causes": [],
                  "next_steps": ["Route to a human engineer"], "runbook_id": "RB-09",
                  "draft_reply": ""}
    else:
        text = next(b.text for b in msg.content if b.type == "text")
        result = json.loads(text)

    result["meta"] = {
        "provider": PROVIDER,
        "model": MODEL_ID,
        "latency_seconds": latency,
        "input_tokens": msg.usage.input_tokens,
        "output_tokens": msg.usage.output_tokens,
        "redactions": redactions,
    }
    print(json.dumps({"category": result["category"], "severity": result["severity"],
                      **result["meta"]}))
    return response(200, result)

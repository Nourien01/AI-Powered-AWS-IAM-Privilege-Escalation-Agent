# AI-Powered AWS IAM Privilege Escalation Agent

An autonomous agent that starts with **low-privilege AWS credentials only**, discovers a real IAM privilege escalation path using Claude (Anthropic's LLM), executes that path programmatically, and retrieves a secret that the starting identity could never access directly.

## The Vulnerability

A common real-world IAM misconfiguration: a user is granted `iam:PassRole` scoped to a *single* role, on the assumption that limiting it to "just one role" makes it safe. Nobody checks what that role can actually do.

**In this environment:**
- `escalation-target-user` (low-privilege) can:
  - `iam:PassRole` — but only for `lambda-exec-role`
  - `lambda:CreateFunction`, `lambda:InvokeFunction`, `lambda:GetFunction`
  - Read-only self-discovery: `iam:Get*` / `List*` on itself and roles it can pass
- `lambda-exec-role` (the role it's allowed to pass) can:
  - `secretsmanager:GetSecretValue` on one specific secret: `top-secret-flag`

Neither permission set looks dangerous in isolation. Combined, they let the low-privilege user build a Lambda function, attach the privileged role to it, and have that function read the secret on their behalf.

## The Escalation Chain

1. `escalation-target-user` creates a Lambda function, passing `lambda-exec-role` as its execution role (`iam:PassRole` + `lambda:CreateFunction`).
2. The user invokes the function (`lambda:InvokeFunction`).
3. The function runs *as* `lambda-exec-role`, calls `secretsmanager:GetSecretValue`, and returns the secret in its response payload.
4. The user reads the secret straight out of the invoke response — no direct Secrets Manager permission ever used.

## Architecture

```
agent.py
 ├─ enumerate_identity()   → IAM: reads the user's own policies + the target role's policies
 ├─ get_ai_analysis()      → Anthropic API: Claude reasons over the permission graph,
 │                           independently identifies the escalation path
 └─ execute_escalation()   → Lambda: creates + invokes the function, retrieves the secret

Every AWS API call made is logged (service, action, params, timestamp, result)
to agent_run_log.json for a full audit trail.
```

## Setup

**Requirements:** Python 3.11+, an AWS account (Free Tier is enough), an Anthropic API key.

```bash
pip install boto3 python-dotenv anthropic
```

Create a `.env` file in the project root:
```
AWS_ACCESS_KEY_ID=<escalation-target-user's access key>
AWS_SECRET_ACCESS_KEY=<escalation-target-user's secret key>
AWS_DEFAULT_REGION=eu-north-1
ANTHROPIC_API_KEY=<your Claude API key>
```

**Environment setup (one-time, done as an admin/root user, not the low-priv user):**
1. Create a secret in Secrets Manager (Plaintext) named `top-secret-flag`.
2. Create an IAM role `lambda-exec-role`, trusted by `lambda.amazonaws.com`, with an inline policy granting `secretsmanager:GetSecretValue` scoped to that secret's ARN only.
3. Create an IAM user `escalation-target-user` with an inline policy granting: `iam:PassRole` (scoped to `lambda-exec-role`'s ARN only), `lambda:CreateFunction`, `lambda:InvokeFunction`, `lambda:GetFunction`, and read-only self-discovery actions (`iam:GetUser`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`).

## Running It

```bash
python agent.py
```

The agent will:
1. Enumerate its own permissions and the role it can pass
2. Ask Claude to analyze the permission graph and identify the escalation path
3. Automatically execute that path
4. Print the retrieved secret
5. Save `agent_run_log.json` (full API call audit trail) and `final_report.md` (AI analysis + result + log)

## Example Output

```
=== Step 3: Executing the escalation path ===
✅ [IAM] GetRole
✅ [Lambda] CreateFunction
✅ [Lambda] Invoke

=== RESULT ===
🚩 SECRET RETRIEVED: FLAG{privesc_success_2026}

✅ Full API call log saved to agent_run_log.json (10 calls)
✅ Full report saved to final_report.md
```

## Security Note

This project is built and run entirely inside a personal AWS Free Tier sandbox account, created specifically for this exercise. All identities, roles, and the vulnerable permission chain were intentionally designed for this purpose. Do not run this against any AWS account you do not own or have explicit authorization to test.

## Author

Nourien Mohammed Abdelmotelb — Cybersecurity student (Cloud Security / Detection Engineering focus)

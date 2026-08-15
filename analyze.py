"""
Day 4: AI reasoning layer.

Reads permission_graph.json (built in Day 3) and sends it to the Claude API,
asking it to find a viable privilege escalation path in the data and explain
it in plain English -- WITHOUT us telling it the answer in advance.
"""

import json
import os
from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()

client = Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

with open("permission_graph.json", "r") as f:
    graph = json.load(f)

SYSTEM_PROMPT = """You are a cloud security analyst specializing in AWS IAM \
privilege escalation. You will be given a JSON permission graph describing \
one or more IAM identities (users and/or roles) and the policies attached \
to them.

Your job:
1. Identify any viable privilege escalation path -- a sequence of actions a \
low-privilege identity could take to reach permissions or resources it does \
not directly have.
2. Classic patterns to look for include (but are not limited to): \
iam:PassRole combined with a service that can assume the passed role \
(Lambda, EC2, etc.), iam:AttachUserPolicy/PutUserPolicy on self, \
iam:CreatePolicyVersion, sts:AssumeRole chains, or any case where a \
low-privilege identity can hand off its limited permissions to a more \
privileged role and then trigger that role's execution.
3. Explain the path in plain English, written so a non-technical manager \
could follow it -- no jargon dumps, walk through it step by step.
4. Rate the severity (Low/Medium/High/Critical) and briefly justify it.
5. Suggest a concrete remediation.

If you find no viable escalation path in the data provided, say so clearly \
instead of inventing one."""

message = client.messages.create(
    model="claude-sonnet-5",
    max_tokens=1500,
    system=SYSTEM_PROMPT,
    messages=[
        {
            "role": "user",
            "content": f"Here is the permission graph:\n\n{json.dumps(graph, indent=2)}\n\n"
                       f"Analyze it and report your findings."
        }
    ],
)

analysis_text = "".join(block.text for block in message.content if block.type == "text")

print("=" * 60)
print("AI ANALYSIS")
print("=" * 60)
print(analysis_text)

with open("analysis_report.md", "w", encoding="utf-8") as f:
    f.write("# AI-Generated Privilege Escalation Analysis\n\n")
    f.write(analysis_text)

print("\n✅ Saved full report to analysis_report.md")
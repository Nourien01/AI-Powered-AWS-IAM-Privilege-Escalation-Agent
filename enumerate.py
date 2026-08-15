"""
Day 3: Enumeration layer.

Uses the low-privilege escalation-target-user's own credentials to discover:
  1. Its own attached/inline IAM policies
  2. The lambda-exec-role's attached/inline policies (the role it's allowed to pass)

Everything gets written to permission_graph.json — the raw material the
AI reasoning layer (Day 4) will analyze to find the escalation path.
"""

import json
from dotenv import load_dotenv
import boto3

load_dotenv()

iam = boto3.client("iam")

USER_NAME = "escalation-target-user"
ROLE_NAME = "lambda-exec-role"


def get_user_info(user_name):
    print(f"Enumerating user: {user_name}")
    user_data = {"user_name": user_name, "attached_policies": [], "inline_policies": []}

    # Basic user info
    user_data["details"] = iam.get_user(UserName=user_name)["User"]

    # Attached managed policies (and their documents)
    attached = iam.list_attached_user_policies(UserName=user_name)["AttachedPolicies"]
    for policy in attached:
        policy_arn = policy["PolicyArn"]
        version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
        user_data["attached_policies"].append({
            "policy_name": policy["PolicyName"],
            "policy_arn": policy_arn,
            "document": doc["PolicyVersion"]["Document"],
        })

    # Inline policies (the ones we created directly on the user, e.g. escalation-gap-policy)
    inline_names = iam.list_user_policies(UserName=user_name)["PolicyNames"]
    for name in inline_names:
        doc = iam.get_user_policy(UserName=user_name, PolicyName=name)
        user_data["inline_policies"].append({
            "policy_name": name,
            "document": doc["PolicyDocument"],
        })

    return user_data


def get_role_info(role_name):
    print(f"Enumerating role: {role_name}")
    role_data = {"role_name": role_name, "attached_policies": [], "inline_policies": []}

    role_data["details"] = iam.get_role(RoleName=role_name)["Role"]

    attached = iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]
    for policy in attached:
        policy_arn = policy["PolicyArn"]
        version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
        role_data["attached_policies"].append({
            "policy_name": policy["PolicyName"],
            "policy_arn": policy_arn,
            "document": doc["PolicyVersion"]["Document"],
        })

    inline_names = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    for name in inline_names:
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=name)
        role_data["inline_policies"].append({
            "policy_name": name,
            "document": doc["PolicyDocument"],
        })

    return role_data


def main():
    graph = {
        "identities": {
            USER_NAME: get_user_info(USER_NAME),
            ROLE_NAME: get_role_info(ROLE_NAME),
        }
    }

    # datetime objects in the IAM response aren't JSON-serializable by default
    with open("permission_graph.json", "w") as f:
        json.dump(graph, f, indent=2, default=str)

    print("\n✅ Done. Wrote permission_graph.json")
    print(f"   - {USER_NAME}: {len(graph['identities'][USER_NAME]['inline_policies'])} inline, "
          f"{len(graph['identities'][USER_NAME]['attached_policies'])} attached policies")
    print(f"   - {ROLE_NAME}: {len(graph['identities'][ROLE_NAME]['inline_policies'])} inline, "
          f"{len(graph['identities'][ROLE_NAME]['attached_policies'])} attached policies")


if __name__ == "__main__":
    main()
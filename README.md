>AI-Powered AWS IAM Privilege Escalation Agent



>  **Project Status:** 🚧 Under Development as in progress aug 2026
---

## Overview

IAM (Identity and Access Management) misconfigurations are one of the leading causes of cloud security incidents. Rather than exploiting software vulnerabilities, attackers often abuse overly permissive IAM configurations to gain unauthorized access or escalate privileges.

This project aims to automate the discovery and exploitation of IAM privilege escalation paths within an AWS environment.

Starting from a low-privilege IAM identity, the agent will:

- Enumerate accessible IAM resources
- Analyze permissions and trust relationships
- Build a permission graph
- Use an LLM to reason about possible privilege escalation chains
- Automatically execute a valid escalation path
- Retrieve a protected secret from AWS Secrets Manager
- Produce an auditable log of every API call performed

This project is developed for educational purposes and is intended to be executed **only against AWS accounts owned by or explicitly authorized for testing by the operator.**

---

# Objectives

The primary goal is to demonstrate how legitimate IAM permissions can unintentionally combine into dangerous privilege escalation paths.

The completed agent will:

- Connect using low-privilege AWS credentials
- Enumerate IAM users, groups, roles, and policies
- Model IAM permissions as a graph
- Identify privilege escalation chains using an LLM
- Explain the discovered attack path in plain English
- Execute the attack automatically using boto3
- Retrieve a protected AWS Secrets Manager secret
- Log every AWS API request for auditing

---

# Planned Features

- IAM Enumeration Engine
- Policy Parser
- Permission Graph Generation
- LLM Reasoning Engine
- Privilege Escalation Detection
- Automated Exploitation Engine
- AWS Secrets Retrieval
- Comprehensive Audit Logging
- Human-readable Security Report

---

# Architecture

```
                    AWS Account
                         │
                         │
               Low Privilege Credentials
                         │
                         ▼
                Enumeration Engine
                         │
                         ▼
              IAM Permission Graph
                         │
                         ▼
               LLM Reasoning Engine
                         │
                         ▼
      Privilege Escalation Identification
                         │
                         ▼
        Automated Exploitation (boto3)
                         │
                         ▼
          AWS Secrets Manager Secret
```

---

# Planned Repository Structure

```
AI-AWS-IAM-Agent/

│
├── agent/
│   ├── enumerate.py
│   ├── graph_builder.py
│   ├── privilege_detector.py
│   ├── exploit.py
│   ├── logger.py
│   └── utils.py
│
├── prompts/
│   └── escalation_prompt.txt
│
├── reports/
│
├── diagrams/
│
├── logs/
│
├── screenshots/
│
├── README.md
│
├── requirements.txt
│
└── main.py
```

---

# Technology Stack

- Python 3
- AWS IAM
- AWS Secrets Manager
- boto3
- Claude API (or equivalent LLM)
- NetworkX (optional)
- Graphviz (optional)

---

# Workflow

1. Authenticate using a low-privilege IAM identity.
2. Enumerate accessible IAM resources.
3. Collect attached and inline policies.
4. Build an internal permission graph.
5. Send permission data to the LLM.
6. Identify possible privilege escalation paths.
7. Select the most viable attack chain.
8. Execute the required AWS API calls.
9. Retrieve the protected secret.
10. Produce execution logs and findings.

---

# Example Privilege Escalation Patterns

The reasoning engine is intended to identify common AWS IAM privilege escalation techniques, including:

- iam:AttachUserPolicy
- iam:AttachRolePolicy
- iam:PutUserPolicy
- iam:PassRole + Lambda
- iam:PassRole + EC2
- sts:AssumeRole chains
- iam:CreatePolicyVersion
- iam:SetDefaultPolicyVersion
- iam:UpdateAssumeRolePolicy

Additional escalation techniques may be supported as development progresses.

---

# Security Notice

This project is designed exclusively for:

- Personal AWS environments
- Security research
- Cloud security education
- Authorized penetration testing

Do **not** use this tool against AWS accounts or cloud resources without explicit authorization.

---

# Current Development Status

## Progress

- [ ] AWS Environment Setup
- [ ] Vulnerable IAM Configuration
- [ ] Enumeration Module
- [ ] Permission Graph
- [ ] LLM Integration
- [ ] Privilege Escalation Detection
- [ ] Automated Exploitation
- [ ] Secret Retrieval
- [ ] API Call Logging
- [ ] Documentation
- [ ] Demo Recording

---

# Future Improvements

- Multi-account support
- Interactive attack graph visualization
- MITRE ATT&CK mapping
- Detection recommendations
- IAM hardening suggestions
- HTML security reports
- CloudFormation lab deployment
- Support for additional AWS services

---

# License

This repository is released for educational and research purposes.

Use responsibly and only in environments where you have explicit authorization.

---

# Author

**Nourien Mohammed**

Computer Science Student | Cybersecurity Enthusiast

from collections import defaultdict
from datetime import datetime, timezone
from password_tools import analyze_password


def assess_vault(records):
    """Assess saved demo records and return findings without exposing passwords."""
    password_groups = defaultdict(list)
    account_results = []

    for record in records:
        password = record["password"]
        password_groups[password].append(record["id"])
        analysis = analyze_password(password)

        account_results.append({
            "id": record["id"],
            "site": record["site"],
            "username": record["username"],
            "strength": analysis["label"],
            "score": analysis["score"],
            "feedback": analysis["feedback"]
        })

    reused_ids = set()
    for account_ids in password_groups.values():
        if len(account_ids) > 1:
            reused_ids.update(account_ids)

    weak_count = sum(1 for item in account_results if item["score"] <= 1)
    reused_count = len(reused_ids)
    total = len(account_results)

    for item in account_results:
        item["reused"] = item["id"] in reused_ids

    return {
        "total_accounts": total,
        "weak_accounts": weak_count,
        "reused_accounts": reused_count,
        "accounts": account_results
    }


def make_report(records):
    assessment = assess_vault(records)
    return {
        "tool": "Credential Security Auditor",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_accounts": assessment["total_accounts"],
            "weak_accounts": assessment["weak_accounts"],
            "accounts_using_reused_passwords": assessment["reused_accounts"]
        },
        "accounts": [
            {
                "website": item["site"],
                "username": item["username"],
                "strength": item["strength"],
                "reused_password": item["reused"],
                "recommendations": item["feedback"]
            }
            for item in assessment["accounts"]
        ],
        "note": "This report does not contain plaintext passwords."
    }

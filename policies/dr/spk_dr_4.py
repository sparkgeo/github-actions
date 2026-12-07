"""SPK_DR_4 (issue #93): every rule of an aws_backup_plan sets a retention
(lifecycle.delete_after) and copies to another vault (copy_action).

A Python check, because a YAML attribute policy cannot say "every rule":
`rule.lifecycle.delete_after` fails any plan with two or more rules, and
`rule.*.lifecycle.delete_after` passes when one rule complies. checkov cannot
tell the destination vault's region from the ARN, so review that by hand.
"""

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck


def _first(block, key):
    value = (block or {}).get(key) or [None]
    return value[0] if isinstance(value, list) else value


class BackupPlanRetainsAndCopies(BaseResourceCheck):
    def __init__(self):
        super().__init__(
            name="Backup plan rules set lifecycle.delete_after and copy to another vault",
            id="SPK_DR_4",
            categories=[CheckCategories.BACKUP_AND_RECOVERY],
            supported_resources=["aws_backup_plan"],
            guideline="https://github.com/sparkgeo/github-actions/blob/main/README.md#dr-check-checkov-policy-pack",
        )

    def scan_resource_conf(self, conf):
        rules = conf.get("rule") or []
        if not rules:
            return CheckResult.FAILED
        for rule in rules:
            if not isinstance(rule, dict):
                return CheckResult.FAILED
            if _first(_first(rule, "lifecycle"), "delete_after") is None:
                return CheckResult.FAILED
            if _first(_first(rule, "copy_action"), "destination_vault_arn") is None:
                return CheckResult.FAILED
        return CheckResult.PASSED


check = BackupPlanRetainsAndCopies()

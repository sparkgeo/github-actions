"""SPK_SLS_1 (issue #183, plan Step 17 Standard): every function's role is a
reference to an IAM role declared in the same configuration, so the role is
reviewed with the function, not a hand-made ARN string.

A Python check, not a graph policy: a checkov `connection` matches an edge in
either direction, so a function with a literal role ARN passed as soon as any
other role referenced it (say a Step Functions role allowed to invoke it).
This reads the function's own role attribute instead. A SAM function with no
Role passes: SAM creates one role per function. The shared-role count across
functions is serverless-roles.py (one resource at a time cannot count).
"""

import functools
import re

from checkov.cloudformation.checks.resource.base_resource_check import BaseResourceCheck as CfnCheck
from checkov.cloudformation.parser import parse as cfn_parse
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck as TfCheck

ID = "SPK_SLS_1"
NAME = "Lambda function uses a role declared in this configuration"
GUIDELINE = "https://github.com/sparkgeo/github-actions/blob/main/docs/serverless.md"
# The whole value must be a reference to a role resource; terraform rejects one to an undeclared resource.
TF_ROLE_REF = re.compile(r"^(\$\{)?aws_iam_role\.[A-Za-z_][A-Za-z0-9_-]*(\[[^\]]*\])?\.arn\}?$")


class FunctionRoleTerraform(TfCheck):
    def __init__(self):
        super().__init__(name=NAME, id=ID, categories=(CheckCategories.IAM,),
                         supported_resources=("aws_lambda_function",), guideline=GUIDELINE)

    def scan_resource_conf(self, conf):
        role = (conf.get("role") or [""])[0]
        # checkov keeps an unresolved reference as text, e.g. "aws_iam_role.fn.arn"; a variable's default is
        # substituted, so an ARN string (even one naming a role "aws_iam_role.x") fails.
        return CheckResult.PASSED if isinstance(role, str) and TF_ROLE_REF.match(role) else CheckResult.FAILED


@functools.lru_cache(maxsize=None)
def cfn_role_ids(path):
    """Logical ids of the AWS::IAM::Role resources in the template at path, read with checkov's own parser."""
    definitions, _ = cfn_parse(path)
    resources = (definitions or {}).get("Resources") if isinstance(definitions, dict) else None
    return frozenset(k for k, v in (resources or {}).items() if isinstance(v, dict) and v.get("Type") == "AWS::IAM::Role")


class FunctionRoleCloudFormation(CfnCheck):
    def __init__(self):
        super().__init__(name=NAME, id=ID, categories=(CheckCategories.IAM,),
                         supported_resources=("AWS::Lambda::Function", "AWS::Serverless::Function"),
                         guideline=GUIDELINE)

    def scan_resource_conf(self, conf):
        props = conf.get("Properties") or {}
        role = props.get("Role")
        if role is None:
            return CheckResult.PASSED if self.entity_type == "AWS::Serverless::Function" else CheckResult.FAILED
        # Only Fn::GetAtt <logical id>.Arn names a role resource's ARN. Ref of an AWS::IAM::Role gives its
        # name, so a Ref that works here is a Parameter: an ARN from outside the template, like a string.
        # The GetAtt target must be an AWS::IAM::Role in the same template, not a custom resource's Arn.
        keys = {k for k in role if not k.startswith("__")} if isinstance(role, dict) else set()
        att = role.get("Fn::GetAtt") if keys == {"Fn::GetAtt"} else None
        if isinstance(att, str):
            att = att.split(".", 1)
        if not (isinstance(att, list) and len(att) == 2 and all(isinstance(a, str) for a in att) and att[1] == "Arn"):
            return CheckResult.FAILED
        # checkov's parser records the template each mapping came from.
        template = props.get("__file__") or role.get("__file__")
        return CheckResult.PASSED if template and att[0] in cfn_role_ids(template) else CheckResult.FAILED


check_tf = FunctionRoleTerraform()
check_cfn = FunctionRoleCloudFormation()

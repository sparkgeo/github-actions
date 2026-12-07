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

from checkov.cloudformation.checks.resource.base_resource_check import BaseResourceCheck as CfnCheck
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck as TfCheck

ID = "SPK_SLS_1"
NAME = "Lambda function uses a role declared in this configuration"
GUIDELINE = "https://github.com/sparkgeo/github-actions/blob/main/docs/serverless.md"


class FunctionRoleTerraform(TfCheck):
    def __init__(self):
        super().__init__(name=NAME, id=ID, categories=(CheckCategories.IAM,),
                         supported_resources=("aws_lambda_function",), guideline=GUIDELINE)

    def scan_resource_conf(self, conf):
        role = (conf.get("role") or [""])[0]
        # checkov keeps an unresolved reference as text, e.g. "aws_iam_role.fn.arn".
        return CheckResult.PASSED if isinstance(role, str) and "aws_iam_role." in role else CheckResult.FAILED


class FunctionRoleCloudFormation(CfnCheck):
    def __init__(self):
        super().__init__(name=NAME, id=ID, categories=(CheckCategories.IAM,),
                         supported_resources=("AWS::Lambda::Function", "AWS::Serverless::Function"),
                         guideline=GUIDELINE)

    def scan_resource_conf(self, conf):
        role = (conf.get("Properties") or {}).get("Role")
        if role is None:
            return CheckResult.PASSED if self.entity_type == "AWS::Serverless::Function" else CheckResult.FAILED
        # Ref or Fn::GetAtt names a resource in this template; a string is a literal ARN.
        return CheckResult.PASSED if isinstance(role, dict) and ("Ref" in role or "Fn::GetAtt" in role) else CheckResult.FAILED


check_tf = FunctionRoleTerraform()
check_cfn = FunctionRoleCloudFormation()

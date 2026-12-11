#!/usr/bin/env bash
# Sample alert check for stratus-red-team.yml (issue #178): exit 0 when
# GuardDuty raised a finding of an expected type since the detonation, 1 when
# not. Called as: guardduty-alert-check.sh <technique id> <detonated at, ISO 8601 UTC>
# The last line printed becomes the run's evidence.
#
# GuardDuty alone does not cover every technique: an unmapped one exits 1
# (missed), which is the result to act on with a SIEM rule. Copy this into the
# calling repository, map each technique you run, and add a check against the
# SIEM once its rules exist. The role needs guardduty:ListDetectors,
# guardduty:ListFindings and guardduty:GetFindings.
set -euo pipefail
TECHNIQUE="$1"
SINCE_MS="$(date -u -d "$2" +%s)000"

# Finding types from https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html
# The *AnomalousBehavior types come from GuardDuty's anomaly model and may not fire in a quiet sandbox.
case "${TECHNIQUE}" in
  aws.credential-access.ec2-steal-instance-credentials)
    # OutsideAWS when the runner is outside AWS; InsideAWS from another AWS account
    TYPES="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS" ;;
  aws.defense-evasion.cloudtrail-stop|aws.defense-evasion.cloudtrail-delete)
    TYPES="Stealth:IAMUser/CloudTrailLoggingDisabled" ;;
  aws.persistence.iam-create-admin-user)
    TYPES="Persistence:IAMUser/AnomalousBehavior PrivilegeEscalation:IAMUser/AnomalousBehavior" ;;
  aws.discovery.ec2-download-user-data)
    TYPES="Discovery:IAMUser/AnomalousBehavior" ;;
  *)
    echo "no GuardDuty finding type mapped for ${TECHNIQUE}"; exit 1 ;;
esac

DETECTOR="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
if [ -z "${DETECTOR}" ] || [ "${DETECTOR}" = "None" ]; then
  echo "GuardDuty is not enabled in this region"; exit 1
fi
CRITERIA="$(jq -cn --argjson since "${SINCE_MS}" --arg types "${TYPES}" \
  '{Criterion: {updatedAt: {GreaterThanOrEqual: $since}, type: {Eq: ($types | split(" "))}}}')"
IDS="$(aws guardduty list-findings --detector-id "${DETECTOR}" --finding-criteria "${CRITERIA}" \
  --max-items 1 --query 'FindingIds[0]' --output text)"
if [ -n "${IDS}" ] && [ "${IDS}" != "None" ]; then
  echo "GuardDuty finding ${IDS} (${TYPES})"; exit 0
fi
echo "no GuardDuty finding of ${TYPES} since $2"; exit 1

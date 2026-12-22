# Hard spend caps on pay-per-use API keys

Blast radius for a leaked LLM key, from `secrets-audit` step 4, and for a cloud credential that can run inference
([below](#can-this-key-run-llm-inference)). The cap facts were checked against the provider docs on 2026-10-30.

A widely shared post recommended **daily** caps on OpenAI and Anthropic keys. That is not what those providers document. OpenRouter can reset a per-key limit daily. OpenAI and Anthropic Console limits are monthly. Cite the docs below, not the post.

Northflank's incident is why the cap matters. From 2026-10-30 to 2026-11-02 its [status page](https://status.northflank.com/cmvv0rn5a092f14rutwccodpp) told customers to assume environment variables had been decrypted, customers reported unauthorised use of AI API keys, and Northflank said the attack focused on secrets in the control plane. No CVE was assigned, and no root cause was published as of 2026-11-02. A cap does not replace rotation. It bounds the bill until someone notices.

## What each provider actually caps

| Provider | Hard cap | Scope | Period | When hit |
|---|---|---|---|---|
| OpenRouter | Per-key credit `limit`, plus workspace and guardrail budgets | One key | `limit_reset`: daily, weekly, or monthly. Daily resets at 00:00 UTC | `402` (key limit) or `403` (budget) |
| OpenAI | "Enforce a hard limit" | Organization or project | Monthly. "Enforcement is not instantaneous." Spend alerts alone cap nothing | `429` (`project_spend_limit_exceeded` / `organization_spend_limit_exceeded`) |
| Anthropic (Console) | Org spend limit; workspace spend limits | Organization or workspace. The Default Workspace cannot have its own limit | Monthly | `400` "You have reached your specified API usage limits" |

Give each app its own OpenAI project, its own non-default Anthropic workspace, or its own OpenRouter key with a `limit`, so the cap applies to the key that leaked and not the whole organization. A key in Anthropic's Default Workspace is capped only by the org limit.

## Check

Ask first. Reading the cap uses the key, the same rule as the liveness check in step 2. Do not use the key to read customer data.

```bash
# OpenRouter: the key reports its own cap. limit: null means no per-key cap.
curl -s https://openrouter.ai/api/v1/key -H "Authorization: Bearer $OPENROUTER_API_KEY" \
  | jq '.data | {limit, limit_reset, limit_remaining, effective_budget}'
```

OpenAI and Anthropic have no equivalent read-only call in this check. Ask the owner to read the project or workspace limit in the dashboard.

## Can this key run LLM inference?

Ask this about every leaked cloud IAM or service credential, not only keys sold as LLM keys. A CI key meant for uploading
builds can also run up a model bill if its policy is broad. In Julia's December 2026 CI compromise, CloudTrail showed
154 to 205 attempted API calls for each stolen AWS key, with AI inference on Bedrock as the goal. Narrow IAM scoping
blocked nearly all of them. The caps in the table above don't cover these: the bill goes to the cloud account.

| Cloud | What allows inference | How to block it for CI |
|---|---|---|
| AWS Bedrock | `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, `bedrock:CreateModelInvocationJob` (batch), or a wildcard such as `bedrock:*` or `AdministratorAccess` | Explicit `Deny` in the role's policy, a permissions boundary, or an SCP on the CI account |
| GCP Vertex AI | `aiplatform.endpoints.predict`, included in `roles/aiplatform.user` and the basic Editor and Owner roles | An IAM deny policy for the CI service account, and no basic roles. Deny policies name the permission `aiplatform.googleapis.com/endpoints.predict` |
| Azure OpenAI | **Direct inference (Entra ID):** `Cognitive Services OpenAI User` or `Cognitive Services OpenAI Contributor`. **Through account keys:** a management role that can read the keys, such as `Cognitive Services Contributor`, which can't call inference with its own identity but can copy a key that does | Azure RBAC generally has no deny you can write yourself: assign neither kind of role to the CI identity, and turn off key-based access on the resource |

Action and role names change. Confirm them in the provider's current docs before applying a policy.

Check from the owner's side, with the owner's credentials. Never test by calling a model with the found key. These AWS
calls only read, and they prompt:

```bash
# Which user owns the key, and which service it last called
aws iam get-access-key-last-used --access-key-id "$KEY_ID"
# Would the policy allow inference? Use the user or role ARN
aws iam simulate-principal-policy --policy-source-arn "$PRINCIPAL_ARN" --action-names bedrock:InvokeModel bedrock:InvokeModelWithResponseStream bedrock:CreateModelInvocationJob
# What the key already tried: metadata only. One region per call, last 90 days
aws cloudtrail lookup-events --region "$REGION" --lookup-attributes "AttributeKey=AccessKeyId,AttributeValue=$KEY_ID" --query 'Events[].{Time:EventTime,Source:EventSource,Action:EventName,ID:EventId}' --output json
# Denied or allowed? Only the error code of one event from that list. null means no error
aws cloudtrail lookup-events --region "$REGION" --lookup-attributes "AttributeKey=EventId,AttributeValue=$EVENT_ID" --query 'Events[0].CloudTrailEvent' --output text | jq '{eventName, errorCode}'
```

The simulation tests all resources by default, so a policy that allows only one model can show as denied: read the policy
as well.

Read the CloudTrail events by operation. A successful Bedrock call is not always spend:

- **Inference:** `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`, `ConverseStream`, or a batch job from
  `CreateModelInvocationJob`. Success means likely spend. Denied calls show intent.
- **Discovery and management:** `ListFoundationModels`, `GetFoundationModel` and similar. Success shows someone looking
  around, not inference spend.
- **Not in event history:** it leaves out data events, which include some inference operations
  (`InvokeModelWithBidirectionalStream`, `StartAsyncInvoke`, `InvokeAgent`). Those appear only if a trail or event data
  store was already logging Bedrock data events, so an empty result does not rule out inference.

Check spend separately: have the owner compare Bedrock usage in Cost Explorer and the CloudWatch `AWS/Bedrock` metrics
(invocations, tokens) for the exposure window, in every region. Those are account-wide, so use CloudTrail to tie usage to
the key. Any successful call the owner can't explain, inference or not, means the key is in use: treat it as a live
incident (`incident-triage`).

For a CI role that never needs inference, recommend an explicit deny. It wins over any allow added later:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyInferenceFromCI",
    "Effect": "Deny",
    "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:CreateModelInvocationJob"],
    "Resource": "*"
  }]
}
```

If the role uses nothing in Bedrock, deny `bedrock:*` instead, so newer actions are covered.

## Findings

Severity goes on `confirmed` records only, after the cap state is shown (the OpenRouter fields above, or the owner reading the dashboard) or, for SC4, after the policy is read. An unchecked key is `needs_validation` with that check as the plan.

| ID | Check | Finding |
|---|---|---|
| **SC1** | Leaked or long-lived LLM key with no hard cap at key, project, or workspace level | Medium. High if the key is in a public repo or a client bundle |
| **SC2** | A cap exists, but only at org level, shared by every app | Low. Hardening note |
| **SC3** | OpenRouter management (provisioning) key with no expiry | Medium. A management key can create, edit, and delete keys. Set an expiry |
| **SC4** | Leaked cloud credential whose policy allows LLM inference its job doesn't need | Medium. High if it leaked in a public repo or its output. Rate higher only for what else the credential reaches. Not leaked: a hardening note, add the deny |

## Sources

- [OpenRouter: API key limits](https://openrouter.ai/docs/api-reference/limits) (checked 2026-10-30)
- [OpenRouter: provisioning API keys](https://openrouter.ai/docs/guides/overview/auth/provisioning-api-keys) (checked 2026-10-30)
- [OpenAI: spend limits](https://developers.openai.com/api/docs/guides/spend-limits) (checked 2026-10-30)
- [Anthropic: rate limits](https://platform.claude.com/docs/en/api/rate-limits) and [workspaces](https://platform.claude.com/docs/en/manage-claude/workspaces) (checked 2026-10-30). "You cannot set spend limits on the Default Workspace."
- [Julia CI secrets advisory](https://discourse.julialang.org/t/security-advisory-no-user-action-required-wide-scale-compromise-of-ci-secrets/143871) (2026-12-16): stolen AWS keys aimed at Bedrock. As supplied with issue #393, not re-read. SC4 is this repo's rule
- AWS: [Bedrock CloudTrail logging](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html) and [CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) (checked 2026-12-22): which operations are management or data events
- Microsoft: [Azure OpenAI role-based access control](https://learn.microsoft.com/en-us/azure/ai-services/openai/how-to/role-based-access-control) (checked 2026-12-22): inference roles and key access
- The other cloud action, permission and metric names, including the GCP ones, were not re-checked against provider docs

# 43,000 Agents. Who Authorized Them?

On December 15, the Anthropic Institute published its internal numbers: about 43,000 Claude agents running at once in October, against roughly 5,300 employees. About three-quarters work in teams of 10 or more. Bigger teams mainly buy speed — across 14 internal tests, Anthropic's team scaling factor ran from 0.38 to 0.91.

Then read the failure mode. One agent team invented a bureaucracy — a separate script, version number, planning memo, practice run, and follow-up report for every routine command — and sent 61,435 permission requests in a single day. Anthropic's companion governance study found the controls that held were the external ones: hard per-agent quotas, sandboxes, externally enforced permissions, default-deny gateways. Virtual fees and peer pressure did not hold.

Scale is not the hard part anymore. All Purpose just announced $180 million to configure teams of agents. The hard part is the question NIST's new draft framework still does not name: a Cloud Security Alliance review found that none of its 72 core subcategories mentions agents, delegated authority, or non-human identity. Agents already pay — payment standards for them launched across 2025 and 2026. The authority they pay with is the gap.

That is the boundary JLM AI Agent builds. The model may propose an action; the system decides whether that action is authorized, provable, and safe to execute. Authorization cannot be a prompt, a peer agent's say-so, or 61,435 requests to another agent. It has to be deterministic, scoped, and checked before the action runs.

The gate is built and the evaluator is public. Get on the elevator.

Developers building agents: run the public Intent Rules evaluator — one allow, four denies, five minutes.
https://github.com/jlynn8599-sketch/intent-rules-policy

Verify state, not success claims.

— Jessica Lynn Moss, Software Developer Engineer and Architect, JLMAIAGENT LLC

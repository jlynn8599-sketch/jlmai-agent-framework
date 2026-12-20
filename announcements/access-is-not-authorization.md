Access is not authorization.

Anthropic shipped the distinction in Claude Code 2.1.352: deny and ask rules can now target one parameter of an MCP tool, not just the tool itself. Allow the tool. Deny the repo. That is the unit that matters.

On December 19, PNC's new agreement took effect with the same unit from the bank side: an agent may connect only through a method the bank provides, within accounts, duration, and permissions the customer specifies — and unless the bank expressly permits it, the agent may not initiate a payment or transfer at all.

Tool access is coarse. Account access is coarse. Authorization is specific: this agent, this action, these parameters, this scope — provable after the fact.

And a parameter rule alone is not enough. A parameter the model leaves out never matches. So the default must be deny, and the check must fail closed.

That is the boundary JLM AI Agent builds. The model may propose an action; the system decides whether that action is authorized, provable, and safe to execute. A prompt is not a security boundary.

Developers building agents: run the public Intent Rules evaluator — one allow, four denies, five minutes.
https://github.com/jlynn8599-sketch/intent-rules-policy

Verify state, not success claims.

— Jessica Lynn Moss, Software Developer Engineer and Architect, JLMAIAGENT LLC

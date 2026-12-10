# Verify State, Not Success Claims

The dev community is arriving at a rule my evaluator has enforced from the start: verify the state, not the success claim.

An agent can say "done." An agent can say "approved," "sent," "paid," "deployed." Words are cheap, and in an autonomous system, words are the easiest thing to fake — by accident, by drift, or by design. A success claim is not evidence. The state is the evidence: the ledger entry that balances, the approval recorded before the action, the exact payload that was authorized, the result that matches what was approved.

That is what the Intent Rules evaluator does. It does not ask the agent whether the action should happen. It checks the work order against the policy — intent, scope, approval, limits — and returns one answer: ALLOW or DENY. Default is DENY. Anything it cannot verify, it refuses. Fail closed, every time.

Five questions stand between an agent and an action. Four of the five work orders in the try-it pack get denied — not because the agent is malicious, but because the request is out of scope, over limit, missing approval, or unverifiable. One gets allowed, because it passes every check. That ratio is the point. In a governed system, most actions should have to prove themselves, and the ones that cannot prove themselves should not happen.

The industry is building faster agents, more proactive agents, agents that transact. All of that is coming whether we are ready or not. The question is whether the agent's word is the only thing standing between intent and consequence. It should not be.

So here is the invitation: just get on the elevator. The try-it evaluator is public, it runs in five minutes, and it will show you the rule working — one allow, four denies, every decision written to a verification ledger. You do not have to take my word for any of this. That is rather the point.

Verify state, not success claims.

— Jessica Lynn Moss, Founder, JLM AI Agent LLC

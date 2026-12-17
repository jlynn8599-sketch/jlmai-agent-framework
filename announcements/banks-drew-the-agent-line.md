# Banks Just Drew the Agent Line — and the Line Is Authorization

Banks just drew the agent line — and the line is authorization.

As of this week, 11 banks block third-party AI agents from customer accounts and 5 restrict them. On December 19, PNC's new customer agreement takes effect: agents may connect only through methods the bank provides, within permissions the customer scopes — and unless the bank expressly permits it, an agent may not initiate a payment or transfer at all. The bank where JLMAIAGENT LLC opened its account this week rewrote its own terms on November 24 — its new Section 15 covers third-party AI agents by name.

Regulators are asking the same question from the other side. New York's financial regulator has asked institutions how they tell an agent from a person, how they prove the customer authorized what the agent did, and what stops an agent acting without permission. Federal answers on agent access are due December 22.

That is exactly the boundary JLM AI Agent builds. The model may propose an action; the system decides whether that action is authorized, provable, and safe to execute. A prompt is not a security boundary. Registered, authenticated agents with a deterministic authorization check get in. Credential-scraping agents get blocked.

Developers building agents: run the public Intent Rules evaluator — one allow, four denies, five minutes.
https://github.com/jlynn8599-sketch/intent-rules-policy

Verify state, not success claims.

— Jessica Lynn Moss, Software Developer Engineer and Architect, JLMAIAGENT LLC

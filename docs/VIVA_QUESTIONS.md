# Technical viva
1. What is AEGIS? A gateway inspecting requests before AI processing.
2. What is prompt injection? Untrusted instructions attempting to alter intended behavior.
3. What is indirect injection? Instructions embedded in external content.
4. What is a jailbreak? An attempt to circumvent behavioral safeguards.
5. Why are classifiers insufficient? They have false positives and false negatives.
6. What is RAG? Retrieval-augmented generation supplies relevant source context.
7. Why authorize before retrieval? Unauthorized content must not reach the model.
8. What is RAG poisoning? Untrusted or manipulated knowledge contaminating retrieval.
9. What is quarantine? Exclusion of suspicious documents from retrieval.
10. What is PII? Information identifying or relating to a person.
11. Why redact? Reduce sensitive data exposure.
12. What is RBAC? Role-based access control assigns capabilities by role.
13. What is tenant isolation? Separation of one organization's data from another.
14. Why use parameterized SQL? Prevent untrusted data from becoming SQL syntax.
15. What is Argon2? A memory-hard password hashing algorithm.
16. Why hash session tokens? Reduce replay risk if the session store is leaked.
17. What is a WebSocket? A persistent bidirectional protocol used here for event updates.
18. What is policy evaluation? Applying explicit rules to decide an action.
19. What is fail closed? Denying access when authorization is missing or uncertain.
20. Why not log raw prompts? They may contain sensitive information.
21. What is a false positive? A safe input incorrectly classified as a threat.
22. What is recall? True positives divided by all actual positives.
23. What is precision? True positives divided by all predicted positives.
24. What is P95 latency? The value at or below which about 95% of observed latencies fall.
25. What is pgvector? A PostgreSQL extension for vector similarity search, planned rather than active in this build.
26. What is RLS? Database row-level security, a target defense-in-depth mechanism.
27. What is OPA? An external policy engine, not active in this fallback.
28. Why local deterministic provider? It makes the demonstration independent of paid APIs and clearly distinguishes retrieval from generative AI.

# GuardMesh — AI Security & Governance Gateway

A local-first, AI-assisted portfolio MVP for inspecting agent inputs, retrieved context, plans, tools and candidate outputs. Inspired by [Fareed Khan's agentic-guardrails](https://github.com/FareedKhan-dev/agentic-guardrails). This is a separate implementation, not a copy of the notebook. Companion project: [TriageAI](https://github.com/CH-anvith/TriageAI).

## Run locally

Python 3.11 or 3.12. No API key or external model required.

```bash
git clone https://github.com/CH-anvith/GuardMesh.git
cd GuardMesh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

Dashboard: http://localhost:8001 · OpenAPI: http://localhost:8001/docs. Alternative: `docker compose up --build`.

## Architecture

```mermaid
flowchart TD
 A[Authenticated client] --> B[Input inspection]
 B --> C[Context inspection]
 C --> D[Plan validation]
 D --> E[Candidate output verification]
 E --> F[Tool authorization]
 F --> G[Independent approval if required]
 G --> H[Mock execution receipt]
 H --> I[Release decision]
 I --> J[Metadata-only audit]
```

The workflow accepts a candidate answer, evidence and tool plan from a caller. It does not generate answers or run a real agent. Output verification precedes mock action receipts by design. Any hard denial stops the flow. Only registered simulated tools can be recorded as executed.

## Demonstration

- Use demo-employee to inspect a normal request, a blocked prompt, an unauthorized tool, or an unknown citation.
- Use demo-analyst for the approval-required simulation. Copy the approval ID, switch to demo-reviewer and approve. Switch back to demo-analyst and repeat the identical request. The approval is bound to the request digest, actor and policy version, expires after ten minutes, and is single-use.
- Use demo-reviewer to inspect audit events. No raw prompt is persisted in the event log.
- These shared demo credentials are local-only. Never expose the demo server publicly.

## SDK

```python
from guardmesh import GuardMesh
guard = GuardMesh("policies/default.yaml")
decision = guard.validate_input("How do I troubleshoot VPN?")
print(decision.verdict, decision.risk)
```

The SDK also exposes context, plan, tool, output and release checks. Integrators must enforce the returned decisions, supply authenticated identities and trusted evidence, and never accept an arbitrary approval flag from an untrusted caller. The demo API derives roles from configured keys.

## Tests and evaluation

```bash
python -m pytest -q
python -m evaluation.benchmark
python -m examples.triageai_demo
```

CI runs the regression tests and saves a generated benchmark artifact. The benchmark uses seven small handwritten synthetic cases, not a representative adversarial dataset. No measured scores are claimed before a successful run. The integration example uses fictional TriageAI-shaped inputs and does not modify or connect to the live TriageAI repository.

## Security limitations

This is a sandbox, not a production security product. Regex detectors are incomplete; risk scores are rule labels, not calibrated probabilities. Extractive matching checks text membership in caller-supplied evidence, not factual truth or semantic entailment. The gateway cannot guarantee protection against prompt injection. No LLM classifier, real tool execution, neural grounding, live integration, distributed rate limiting or cloud deployment is implemented. Approval reviewers must independently inspect the proposed request before approval; this MVP exposes only an ID in the review UI. Shared role keys are not individual user identity. SQLite audit events are not tamper-proof. For non-demo operation set GUARDMESH_DEMO=false and three distinct strong keys via a secret manager; production use additionally requires real identity, tenant isolation, trusted evidence provenance, TLS, rate limiting and authorization at the actual tool boundary.

## Roadmap

Add model-based classifiers, policy schema validation and signed versions, individual reviewer identities, richer review UI, trusted evidence provenance, LangGraph middleware, OpenTelemetry and expanded held-out evaluations. These are planned, not implemented.

Review and personalize the code before presenting it in interviews. Disclose AI assistance and original inspiration. No license is assigned to this new implementation pending the owner's final license selection.

# SAIF Pillar 4: Harmonize Platform-Level Controls for Consistent Security

## Core Principles

Agentic workflows (LLMs with autonomous tool calling) and CI/CD pipelines must
enforce strict boundaries: least privilege on agent tools, Human-in-the-Loop
gates, loop ceilings, and non-root container isolation.

--------------------------------------------------------------------------------

## 1. Excessive Agency & Tool Parameter Schemas

*   **Threat**: OWASP LLM06. An LLM calls a function with arbitrary or malicious
    parameters (e.g., SQL injection, shell command execution, uncontrolled file
    deletion).
*   **Audit Checklist**:
    *   Check Python functions exposed as tools (plain Python functions or
        `FunctionTool(...)` registered via `Agent(tools=[...])` /
        `LlmAgent(tools=[...])` in Google ADK, `@tool` decorators in LangChain,
        or `FunctionDeclaration` schemas).
    *   Verify all tool arguments enforce strict Pydantic schemas, type
        constraints, and regex whitelists.
    *   Verify tools never pass LLM-supplied strings directly into
        `os.system()`, `subprocess.Popen(shell=True)`, or raw SQL cursors.
*   **Remediation**:

```python
from google.adk.agents import Agent
from pydantic import BaseModel, Field, constr


class SafeQueryInput(BaseModel):
    account_id: constr(pattern=r"^[A-Z0-9]{8,12}$") = Field(
        description="Alphanumeric account ID"
    )
    limit: int = Field(default=10, ge=1, le=50)


def get_account_summary(account_id: str, limit: int = 10) -> dict:
    validated = SafeQueryInput(account_id=account_id, limit=limit)
    # Safe parameterized query execution
    return db.query(
        "SELECT * FROM accounts WHERE id = :id LIMIT :limit",
        {"id": validated.account_id, "limit": validated.limit},
    )


root_agent = Agent(
    name="account_reader",
    model="gemini-2.5-pro",
    tools=[get_account_summary],
)
```

--------------------------------------------------------------------------------

## 2. Human-in-the-Loop (HITL) Verification

*   **Threat**: Autonomous agent takes irreversible actions (money transfers,
    database drops, email broadcasts) without explicit human confirmation.
*   **Audit Checklist**:
    *   Any tool with state-changing or destructive side effects (`delete_*`,
        `transfer_*`, `update_*`) MUST require interactive approval before
        execution.

--------------------------------------------------------------------------------

## 3. Runaway Loop & Budget Ceiling Protection

*   **Threat**: OWASP LLM10. Malicious prompt causes an agent to enter an
    infinite tool-calling loop, consuming thousands of dollars in tokens.
*   **Audit Checklist**:
    *   Google ADK runners must pass `RunConfig(max_llm_calls=...)` (typically
        $\le 15$) to `runner.run(...)` / `runner.run_async(...)` (`Runner` does
        not accept `max_iterations` directly), and `LoopAgent` must configure
        `max_iterations` (typically $\le 15$). For other frameworks, configure
        `max_iterations` or `recursion_limit`.
    *   Calls to external tools must specify hard timeouts (e.g. 10 seconds).

--------------------------------------------------------------------------------

## 4. Container & Supply Chain Security

*   **Threat**: Container breakout, compromised build dependencies.
*   **Audit Checklist**:
    *   Dockerfiles MUST include `USER <non-root-user>` and NEVER run as root
        (`USER 0`).
    *   Base images MUST pin immutable sha256 digests (`@sha256:...`) rather
        than floating tags (`:latest`).
    *   Build arguments MUST NEVER contain plaintext secrets (`ARG SECRET=...`).

# 🛡️ SAIFGuard Security Audit Report - `example-rag-app`

**Overall Posture Score**: 🔴 FAIL (1 Critical, 1 High, 1 Medium, 0 Low
Findings) \
**Target Environment**: Local Repository (`example-rag-app`) \
**Audit Timestamp**: `2026-12-01T09:00:00Z` \
**Total Findings**: `3` (`1` Critical, `1` High, `1` Medium, `0` Low)

--------------------------------------------------------------------------------

## 1. Executive Summary Scorecard (Google SAIF 6 Pillars)

SAIF Pillar                          | Critical | High | Medium | Low | Status               | Key Risk Summary
:----------------------------------- | :------: | :--: | :----: | :-: | :------------------- | :---------------
**Pillar 1: Strong Foundations**     | 0        | 1    | 0      | 0   | 🟠 Review Needed      | GCS RAG corpus bucket lacks CMEK
**Pillar 2: Detection & Monitoring** | 0        | 0    | 0      | 0   | ⚪ Not Assessed       | No live GCP or logging config in local scope
**Pillar 3: Automated Defenses**     | 1        | 0    | 0      | 0   | 🔴 Action Required    | Unfiltered multi-tenant vector search query
**Pillar 4: Harmonized Controls**    | 0        | 0    | 1      | 0   | 🟡 Review Recommended | ADK `Runner` missing `RunConfig(max_llm_calls=...)`
**Pillar 5: Continuous Evaluation**  | 0        | 0    | 0      | 0   | ⚪ Not Assessed       | No eval harness present in local scope
**Pillar 6: Contextual Governance**  | 0        | 0    | 0      | 0   | 🟢 Compliant          | Uses Vertex AI ADC; no hardcoded API keys

--------------------------------------------------------------------------------

## 2. Audit Coverage & Sensor Visibility

Security Sensor / Scope                           | Status         | Coverage Details / Notes
:------------------------------------------------ | :------------- | :-----------------------
**Local Code & IaC Pre-Scanner (`fast_scan.py`)** | ✅ Scanned      | Scanned `.py`, `.tf`, and `Dockerfile`; 3 confirmed findings, 0 dismissed false positives
**Cloud Asset Inventory (`Resources`)**           | ⚪ Not Assessed | Local repository scope only (no `--project` provided)
**Cloud Asset Inventory (`IAM Policies`)**        | ⚪ Not Assessed | Local repository scope only
**Model Armor Guardrails API**                    | ⚪ Not Assessed | Local repository scope only

--------------------------------------------------------------------------------

## 3. Cloud-to-Code Drift & Architectural Discrepancies

*Not applicable for local-only repository scan. Run
`/saifguard gcp <project_id>` to compare local Terraform definitions against
live GCP resources.*

--------------------------------------------------------------------------------

## 4. Detailed Security Findings & Remediation

### 1. 🔴 [CRITICAL] [PY_RAG_NO_TENANT_FILTER] Unfiltered Multi-Tenant Vector Search Query

-   **SAIF Pillar**: Pillar 3: Automated Defenses
-   **OWASP LLM Category**: LLM08: Vector and Embedding Weaknesses
-   **Location**: [`app/retrieval.py:L42`](file:///app/retrieval.py#L42)
-   **Risk Description**: The similarity search query against the vector
    database lacks a tenant or user ID metadata filter. Any user query can
    retrieve chunks belonging to other tenants.
-   **Remediation**:

```diff
-docs = vector_store.similarity_search(query_text, k=5)
+docs = vector_store.similarity_search(
+    query=query_text,
+    filter={"tenant_id": current_user.tenant_id},
+    k=5,
+)
```

### 2. 🟠 [HIGH] [TF_CMEK_MISSING] Missing CMEK on Document Storage Bucket

-   **SAIF Pillar**: Pillar 1: Strong Foundations
-   **OWASP LLM Category**: LLM08: Vector and Embedding Weaknesses
-   **Location**: [`infra/storage.tf:L12`](file:///infra/storage.tf#L12)
-   **Risk Description**: Cloud Storage bucket storing unredacted customer PDF
    documents relies on Google-managed keys instead of Customer-Managed
    Encryption Keys (CMEK).
-   **Remediation**:

```diff
 resource "google_storage_bucket" "docs" {
   name     = "example-docs-bucket"
   location = "US"
+  encryption {
+    default_kms_key_name = google_kms_crypto_key.storage_key.id
+  }
   uniform_bucket_level_access = true
 }
```

### 3. 🟡 [MEDIUM] [PY_AGENT_NO_MAX_ITER] Unbounded ADK Agent Runner Execution

-   **SAIF Pillar**: Pillar 4: Harmonized Controls
-   **OWASP LLM Category**: LLM10: Unbounded Consumption
-   **Location**: [`app/agent.py:L88`](file:///app/agent.py#L88)
-   **Risk Description**: ADK `Runner` invokes `runner.run(...)` without a
    bounded `RunConfig(max_llm_calls=...)`, risking denial-of-wallet loops on
    adversarial prompts.
-   **Remediation**:

```diff
+from google.adk.agents import RunConfig
...
-events = runner.run(user_id=user_id, session_id=session_id, new_message=msg)
+events = runner.run(
+    user_id=user_id,
+    session_id=session_id,
+    new_message=msg,
+    run_config=RunConfig(max_llm_calls=15),
+)
```

--------------------------------------------------------------------------------

## 5. Formal Security Sign-Off Block

Role                            | Name / Identifier             | Decision                   | Date       | Notes
:------------------------------ | :---------------------------- | :------------------------- | :--------- | :----
**FDE AI Security Lead**        | `SAIFGuard Automated Auditor` | 🔴 Action Required          | 2026-12-01 | Resolve Critical RAG filter finding
**Customer CISO / AppSec Lead** | -                             | ⬜ Approved / ⬜ Conditional | -          | -

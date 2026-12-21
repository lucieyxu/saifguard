# SAIF Pillar 1: Expand Strong Security Foundations to the AI Ecosystem

## Core Principles
Infrastructure supporting AI workloads must uphold the same baseline enterprise controls as traditional enterprise workloads: strong perimeter defense, Customer-Managed Encryption Keys (CMEK), least-privilege IAM, and VPC Service Controls.

---

## 1. Cloud Armor WAF on AI Endpoints
* **Threat**: Direct Denial of Service (DDoS), volumetric prompt abuse, HTTP request smuggling targeting model inference APIs and internal API gateways.
* **Audit Checklist**:
  * Check both `google_compute_backend_service` (global external ALB) and `google_compute_region_backend_service` (regional external `EXTERNAL_MANAGED` and **regional internal Application Load Balancer** `INTERNAL_MANAGED`) for `security_policy`.
  * Regional Internal Application Load Balancers (`INTERNAL_MANAGED`) support Cloud Armor L7 WAF (`evaluatePreconfiguredWaf`, CEL custom rules, IP/CIDR filtering, and rate limiting) via `google_compute_region_security_policy` (`type = "CLOUD_ARMOR"`) and `google_compute_region_security_policy_rule` in the same region. Note regional policy limits: geo/ASN matching, reCAPTCHA, Adaptive Protection, Threat Intelligence, Address Groups, and native SCC integration are global-only. (L4 passthrough `INTERNAL` NLBs do not support backend WAF policies.)
  * Require **OWASP ModSecurity CRS 4.22** via `evaluatePreconfiguredWaf('<rule>-v422-stable', {'sensitivity': 2})` (e.g., `sqli-v422-stable`, `xss-v422-stable`, `lfi-v422-stable`, `rfi-v422-stable`, `rce-v422-stable`, `methodenforcement-v422-stable`, `scannerdetection-v422-stable`, `protocolattack-v422-stable`, `php-v422-stable`, `sessionfixation-v422-stable`, `java-v422-stable`, `generic-v422-stable`). Avoid legacy CRS 3.0/3.3 (`-v30-*`, `-v33-*`, `evaluatePreconfiguredExpr`); Node.js rules use `generic-v422-stable` in CRS 4.22.
  * **Rule Priority Evaluation Order (Critical)**: Cloud Armor evaluates rules in ascending numeric order (`0` highest -> `2147483647` default) and **stops on the first enforced match**. Inspect existing policy priorities before adding new rules and strictly follow this order:
    1. **Explicit IP/CIDR/geo/threat-intel deny rules (`100–999`)** first, so unauthorized sources are dropped before L7 WAF evaluation or preview logging.
    2. **Preconfigured OWASP CRS 4.22 WAF and L7 CEL deny rules (`1000–4999`)** next; place `preview = true` rules *after* enforced IP/geo deny rules so load balancer logs do not record preview matches on already-blocked traffic.
    3. **Rate-limiting (`throttle` / `rate_based_ban`) rules (`5000+`, near the bottom)** last, just above a default-allow (`2147483647`) rule. Because `conform_action = "allow"` is the only supported conform action, placing a broad rate-limiting rule ahead of WAF/deny rules (or using `src_ip_ranges = ["*"]` inside a default-deny policy) **short-circuits** evaluation and bypasses all lower-priority deny and WAF rules.
  * **Cloud Armor RE2 Regex Constraints**: Custom CEL `.matches()` rules use RE2 with capturing groups explicitly rejected by the Cloud Armor API (`HTTP 400: Capture Groups are not allowed`). Always use **non-capturing groups `(?:...)`** (never `(...)` or `(?P<...>)`), never use lookarounds (`(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`) or backreferences (`\1`), and omit JavaScript `/` delimiters.
  * **Cloud Armor Logging Level**: Keep `advanced_options_config { log_level = "NORMAL" }` (the default) for production baselines. Do not set `log_level = "VERBOSE"` in generic hardening diffs; reserve `VERBOSE` strictly for temporary false-positive tuning because it logs matched request header/payload snippets (PII/prompt leakage risk) and increases Cloud Logging volume.
  * **Surgical Backend Diffs**: When attaching `security_policy` to an existing backend service, keep the change minimal and preserve existing or default operational settings (do not introduce or modify `timeout_sec`, `connection_draining_timeout_sec`, or unrelated attributes).
* **Remediation**:
```hcl
# Global External ALB policy
resource "google_compute_security_policy" "ai_armor_policy" {
  name = "ai-endpoint-protection"

  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
      }
    }
    description = "OWASP CRS 4.22 SQLi and XSS protection"
  }

  rule {
    action   = "rate_based_ban"
    priority = 5000
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP"
      ban_duration_sec = 600
      rate_limit_threshold {
        count        = 100
        interval_sec = 60
      }
      ban_threshold {
        count        = 500
        interval_sec = 60
      }
    }
    description = "Rate limit after WAF evaluation (conform_action=allow short-circuits lower rules)"
  }

  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    description = "Default rule"
  }
}

resource "google_compute_backend_service" "model_service" {
  name            = "vertex-model-backend"
  security_policy = google_compute_security_policy.ai_armor_policy.id
}

# Regional Internal ALB (`INTERNAL_MANAGED`) L7 WAF policy
resource "google_compute_region_security_policy" "internal_alb_waf" {
  name   = "internal-alb-waf-policy"
  region = var.region
  type   = "CLOUD_ARMOR"
}

resource "google_compute_region_security_policy_rule" "internal_sqli_xss" {
  region          = var.region
  security_policy = google_compute_region_security_policy.internal_alb_waf.name
  priority        = 1000
  action          = "deny(403)"
  match {
    expr {
      expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
    }
  }
  description = "OWASP CRS 4.22 protection for internal ALB"
}

resource "google_compute_region_backend_service" "internal_api" {
  name                  = "internal-api-backend"
  region                = var.region
  load_balancing_scheme = "INTERNAL_MANAGED"
  security_policy       = google_compute_region_security_policy.internal_alb_waf.id
}
```

---

## 2. Customer-Managed Encryption Keys (CMEK)
* **Threat**: Model weight exfiltration, dataset poisoning via unencrypted persistent disks, regulatory non-compliance.
* **Audit Checklist**:
  * Verify `google_storage_bucket` stores model artifacts with `kms_key_name`.
  * Verify `google_sql_database_instance` and `google_bigquery_dataset` (vector databases & document stores) enforce `kms_key_name`.
* **Remediation**:
```hcl
resource "google_storage_bucket" "model_artifacts" {
  name     = "project-model-artifacts"
  location = "US"
  encryption {
    default_kms_key_name = google_kms_crypto_key.ai_storage_key.id
  }
  uniform_bucket_level_access = true
}
```

---

## 3. VPC Service Controls (VPC-SC) & Private Service Connect (PSC)
* **Threat**: Exfiltration of training data or fine-tuned weights over public internet routing.
* **Audit Checklist**:
  * Ensure Vertex AI API (`aiplatform.googleapis.com`) is included in the VPC-SC Service Perimeter (`google_access_context_manager_service_perimeter`).
  * Verify Vertex AI custom endpoints connect via PSC or dedicated VPC peering, disabling public IP ingress.

---

## 4. Model Armor Infrastructure
* **Threat**: Bypassing application-layer sanitization; direct adversarial jailbreaks.
* **Audit Checklist**:
  * Verify Model Armor templates exist in Terraform to filter harmful content, PII, and prompt injection at the platform tier.

# Reference Git Diff Format for Remediation

When providing remediation blocks in the audit output, always format them as minimal, surgical unified diffs targeting specific files and line numbers. Change ONLY the attributes required by the security finding and preserve all unrelated settings and provider defaults:

```diff
--- a/infra/main.tf
+++ b/infra/main.tf
@@ -45,5 +45,6 @@
 resource "google_compute_backend_service" "model_service" {
   name            = "vertex-model-backend"
   protocol        = "HTTPS"
+  security_policy = google_compute_security_policy.ai_armor.id
 }
```

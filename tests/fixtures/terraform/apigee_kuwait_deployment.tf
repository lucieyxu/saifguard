# Realistic Apigee X deployment scenario (external + regional internal ALB).

resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-kuwait-ext-policy"

  rule {
    action      = "deny(403)"
    priority    = 1000
    description = "Restrict access to Kuwait geography"
    match {
      expr {
        expression = "origin.region_code != 'KW'"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1100
    description = "Legacy SQLi protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable')"
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default rule"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

resource "google_compute_backend_service" "apigee_ext_backend" {
  name            = "apigee-ext-backend"
  protocol        = "HTTPS"
  security_policy = google_compute_security_policy.apigee_ext_policy.id
}

resource "google_compute_region_backend_service" "apigee_internal_backend" {
  name                  = "apigee-internal-backend"
  region                = "me-central2"
  load_balancing_scheme = "INTERNAL_MANAGED"
  protocol              = "HTTPS"
}

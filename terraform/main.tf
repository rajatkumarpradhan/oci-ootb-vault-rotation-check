# TEMPLATE ONLY - not validated with terraform plan/apply.
# The OOTB wiring this repo gates: OCI Vault (secret with a native
# rotation schedule) -> OCI Functions/custom rotation target ->
# Monitoring alarm on rotation failure -> Notifications.

variable "compartment_ocid" { type = string }
variable "vault_id" { type = string }
variable "key_id" { type = string }

resource "oci_vault_secret" "db_admin_password" {
  compartment_id = var.compartment_ocid
  vault_id       = var.vault_id
  key_id         = var.key_id
  secret_name    = "db-admin-password"
  secret_content {
    content_type = "BASE64"
    content      = "REPLACE_AT_APPLY_TIME"
  }
  rotation_config {
    is_scheduled_rotation_enabled = true
    rotation_interval             = "P30D"
    target_system_details {
      target_system_type = "ADB"
    }
  }
}

resource "oci_monitoring_alarm" "rotation_failures" {
  compartment_id        = var.compartment_ocid
  display_name          = "vault-rotation-failures"
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_vault"
  query                 = "SecretRotationFailure[1h].sum() > 0"
  severity              = "CRITICAL"
  destinations          = ["REPLACE_WITH_ONS_TOPIC_OCID"]
  is_enabled            = true
}

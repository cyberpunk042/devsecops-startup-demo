# A monthly cost budget. Unexpected spend is a security signal as much as a
# financial one: stolen credentials are most often used to mine crypto.
resource "aws_budgets_budget" "monthly" {
  name         = local.names.budget
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # E-mail directly: a budget publishing to the encrypted topic would need
  # its own key policy grant, for no gain.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.alert_emails
  }

  # Forecast over the limit: the warning arrives while there is still time.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.alert_emails
  }
}

# Settings of the baseline, reviewed like code. Not secrets: replace the
# example values with your own. account_id and region come from repository
# variables (TF_VAR_* in .github/workflows/terraform.yml).
#
# Each value to replace carries an EXAMPLE comment. Replace the value, then
# delete that comment: the apply job refuses to run while one is left.

alert_emails = ["jfm.devops.expert@gmail.com"]

security_contact = {
  name  = "Jean"
  title = "Senior DevOps Engineer"
  email = "jfm.devops.expert@gmail.com"
  phone = "+15819915326"
}

monthly_budget_usd = 50

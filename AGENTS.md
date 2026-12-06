# Credential Broker

GitHub is authoritative. Use focused non-draft pull requests against current main. Run `pnpm verify` in Cloudflare's runtime before requesting review. Keep merge and production deployment separately authorized. Pre-review testing uses only synthetic credentials. Never run untrusted code with deployment or production credential access.

Keep provider authentication independent from task execution. Use supported native Codex authentication and preserve subscription usage. Enable only integrations whose documented use covers the intended runtime and credential handling. Keep production identity links, policies, client keys and Secrets Store configuration out of source control and public CI output.

Follow the Métis and FTOPS release pattern. Credentials owns its direct Custos integration. Wrangler owns Worker deployment. Production changes run through GitHub Actions from a reviewed merge to main. Use local tooling for validation only and keep production configuration out of the dashboard.

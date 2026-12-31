---
type: changed
---
#### `secure` titles a hardcoded config value by the vendor the shared credential list gives it

- SEM-CRED-002 (a secret in a config file) and SEM-CRED-004 (a secret in an MCP
  server `env` block) put the vendor of the value in the finding's title. The
  vendor now comes from the one list the rest of the tool reads, so a Hugging
  Face token is titled `Hugging Face token hardcoded in MCP server config`,
  where it was titled by its key name, or as `secret`. GitLab, npm, Stripe and
  SendGrid values and JSON Web Tokens are named the same way.
- Titles that already named a vendor are more exact. `GitHub token` is now
  `GitHub personal access token`, `GitHub OAuth token`, `GitHub app token`,
  `GitHub user-to-server token` or `GitHub fine-grained token`; `OpenAI API key`
  is `OpenAI project key` or `OpenAI legacy key`; `AWS access key` is
  `AWS access key ID`. All five Slack token types are titled `Slack token`.
- A value that begins `sk-` and is neither an `sk-ant-api` key nor an `sk-proj-`
  key is titled `OpenAI legacy key`. That includes a value that begins `sk-ant-`
  in another form, which was titled `Anthropic API key`.
- The findings themselves are the same: the same check, severity, file and
  line. Only the title changes, and with it the description and evidence text
  that repeat it. A value with no vendor shape is still titled by its key name.

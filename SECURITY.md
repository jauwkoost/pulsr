# Security

Pulsr can manage a whole server, so security problems are taken seriously.

**Do not report a vulnerability in a public issue.** Use [Report a vulnerability](https://github.com/jauwkoost/pulsr/security/advisories/new) instead; only the maintainer can read that. Describe what goes wrong, how to reproduce it and which version you use (`sudo pulsr status`).

Only the latest release gets security fixes.

## Good to know

- Anyone who can log in to the dashboard as administrator can control every connected server. Use a strong password and two-factor authentication.
- The key that connects servers to the dashboard is a secret. If it leaked, replace it with `sudo pulsr new-key`.
- Backups made with `pulsr backup` contain keys and password hashes.
- View-only accounts cannot change anything, but have no two-factor authentication.

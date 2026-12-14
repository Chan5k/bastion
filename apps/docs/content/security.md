# Security

Bastion treats uploaded projects, release artifacts, mappings and licensing
records as sensitive customer data.

Platform controls include:

- private storage and access-controlled downloads;
- organization and project access boundaries;
- role-based permissions;
- scoped API credentials;
- audit history for sensitive actions;
- retention controls for temporary build data.

Use individual accounts, grant the minimum role required and rotate credentials
when team access changes. Never place administrative credentials in source code,
build logs or support messages.

No client-side protection is absolute. Keep server-side authorization, secrets
and business-critical decisions outside distributed applications whenever
possible.

Security architecture details and assessment material are shared only through
authorized review channels.

# GEMS CareDesk dashboard

Parent feedback dashboard for CareDesk (https://caredesk.gemseducationindia.com), opened from the Reports Hub.
Live: https://gemseducationindia.github.io/gems-caredesk-dashboard/

- `build.py` pulls CareDesk **read only** (GET requests; nothing written, no emails) and writes one encrypted file per Reports Hub login to `d/<uid16>.enc`.
- Access follows the hub logins (`gems-team-productivity/logins.json`): admin or "all" = every campus; a campus login = its campuses only; central, counsellor and service logins get no file.
- No parent, student or staff names, phones or emails are published. Ticket "With" is a role (class teacher, coordinator, principal).
- `site/index.html` signs in with the hub session (same site), or the hub username and password.
- `.github/workflows/refresh.yml` runs hourly at :17 and on demand. Secret: `CAREDESK_TOKEN` (CareDesk API key:secret).
- Pages: branch `gh-pages`, root.
- If the key can't open HD Ticket (its user is in no CareDesk team), ticket counts come from the ticket email trail and campus, status and rating show as pending.

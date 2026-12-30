# NULL:Σ (Stage 1)

## How it works
- **GitHub Pages** shows the website (the screens).
- **Supabase** is the backend: logins, database, live updates. Chosen because one free service does all three.
- **Invitations:** one-use, 24 hours, only a fingerprint (hash) is stored.
- **Expiry:** each message gets its own 5-minute timer from the server. Expired ones cannot be read and are deleted every minute. The browser also removes them from the screen.
- **Private messages:** to be encrypted in the browser (Stage 3).

## Setup
1. Create a project at supabase.com.
2. In Authentication settings, turn **off** email confirmation, set a strong minimum password length, and enable TOTP two-factor.
3. Paste all of `schema.sql` into SQL Editor and run it.
4. Never put the `service_role` key in the website or GitHub.

## Your admin account (after Stage 2 gives you the registration screen)
Run, using your own long secrets:

    update settings set gate_hash = extensions.crypt('YOUR-GATE-PASSWORD', extensions.gen_salt('bf',12)) where one;
    insert into invites(token_hash) values (encode(extensions.digest('YOUR-LONG-FIRST-CODE','sha256'),'hex'));

Register with that code, then run:

    update members set role='admin' where username='YOURS';

## Stages
1. Database (this one, not yet tested)
2. Landing page, registration, login, public chat
3. Encrypted private messages, notifications, invites, blocking, reporting, settings
4. Admin panel and security controls
5. Testing and deployment

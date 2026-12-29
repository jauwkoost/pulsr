# Changelog

[Nederlands](CHANGELOG.nl.md)

## 1.5.0

**New**
- Security check of your websites, every day and with a button under **Sites**: files that should not be public (such as `.env` and `.git`), https, cookies and security headers. You get a notification when a file with possible secrets is public
- Known security holes in the packages of your apps (npm, Composer and pip), visible when you tap an app. Pulsr sends the names and versions of public packages to osv.dev for this. Turn it off with `PULSR_PACKAGE_CHECK='0'` in `/opt/pulsr/.env`

## 1.4.0

**New**
- The console has buttons for Ctrl+O and Ctrl+X, so you can save and close a file in nano on your phone

## 1.3.1

**Fixed**
- Push notifications failed on every device ("Missing 'sub' from claims"): the contact address sent to the push services is now always valid, also when `PULSR_PUSH_CONTACT` contains a path

## 1.3.0

**New**
- The console keeps running when you close the app, lock your phone or lose the connection (when `tmux` is on the server). Open it again and you are back in the same session, with what happened in the meantime. **End** closes the session for real

## 1.2.0

**New**
- With an update link you can also go back to the previous version. This also works with links you already made

## 1.1.0

**New**
- Update links: give someone a link and a password to update one app with one button, without an account. You get a notification when it is used, and can withdraw the link at any time

## 1.0.0

The first official release.

**New**
- Block IP addresses in the firewall, on one server or all of them, straight from the list of failed SSH logins
- Servers that go offline stay visible, also after the dashboard restarts, and can be removed
- When a container keeps restarting, Pulsr shows what the log says
- Warning when a big new version of a container is ready (from 2 to 3, for example)
- Set up backups and disks on the screen instead of in a file
- Notifications through Telegram, ntfy and email
- View-only accounts
- `pulsr backup` and `pulsr restore`; a backup is made automatically before every update
- `pulsr new-key` replaces the secret key between your servers
- What is new, shown next to the update button

**Changed**
- Pulsr now follows released versions instead of every change
- Updates download a ready-made image, so they no longer have to be built on your server
- `pulsr update` and `pulsr restart` also work from the console in Pulsr
- The bars on the phone stay in place after using the keyboard

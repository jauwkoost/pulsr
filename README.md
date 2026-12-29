# Pulsr

**English** · [Nederlands](README.nl.md)

[![Tests](https://github.com/jauwkoost/pulsr/actions/workflows/test.yml/badge.svg)](https://github.com/jauwkoost/pulsr/actions/workflows/test.yml) [![Release](https://img.shields.io/github/v/release/jauwkoost/pulsr)](https://github.com/jauwkoost/pulsr/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

One page that keeps an eye on all your Linux servers. You install it with one command, answer a few questions, and Pulsr finds out by itself what is running.

![Pulsr overview](docs/overview.png)

## Install

On the server that gets the dashboard:

```sh
curl -fsSL https://raw.githubusercontent.com/jauwkoost/pulsr/main/install.sh | sudo bash
```

The installer asks for:

1. The language: English or Dutch
2. Whether you have more than one server, and what this server is called
3. A username and password (press Enter for `admin` / `admin`)
4. The port, and whether you want to connect a domain
5. Whether to allow a root console in the browser, and automatic updates

At the end you see the address. **Log in right away if you kept `admin` / `admin`:** Pulsr then makes you choose your own password before it shows anything. Until you do, anyone who can reach the address can do that instead of you.

You need a Linux server with root access. Git, curl and Docker are installed if they are missing. System updates from the dashboard work on Debian and Ubuntu; the rest works on other distributions too.

## What Pulsr finds by itself

- **Load**: processor, memory, network and the heaviest processes
- **Storage**: every connected disk, a forecast of when it will be full, and disk health (SMART)
- **Apps**: all Docker containers and compose projects, with logs, restart and update buttons. When a container keeps restarting, you see what the log says
- **Big updates**: a warning when a container is about to go to a new main version, from 2 to 3 for example
- **Websites**: domains from Caddy, nginx, Apache, Traefik and Nginx Proxy Manager, checked every minute, including the certificate
- **Services**: running systemd services, with an alert when one fails
- **Security**: open ports, firewall, SSH settings, fail2ban, failed logins, pending updates

You can add other websites under **Sites → Add site**.

## More than one server

The first server gets the dashboard. Every other server gets a small agent that connects to the dashboard, so no port has to be open there.

1. If the servers are not on the same network, [connect a domain](#connect-a-domain) first. The connection is then encrypted.
2. In Pulsr, open **⋯ → Add server** and copy the command. On the server itself, `sudo pulsr add-server` shows the same command.
3. Log in to the other server with SSH, paste the command and answer the questions.

The server appears in the dashboard within a minute. Repeat this for every server.

Is a server gone for good? Run `sudo pulsr uninstall` there, open the server in Pulsr after a minute and choose **Remove this server**.

## Connect a domain

```sh
sudo pulsr domain
```

Pulsr takes you through the steps:

1. Add an **A record** at your DNS provider that points, for example, `pulsr.example.com` to the IP address Pulsr shows. Pulsr checks whether it works.
2. Is the server at home? Then forward ports **80** and **443** in your router to this server.
3. Pulsr looks at which web server you use:

| On your server | What happens |
|---|---|
| Nothing yet | Pulsr starts Caddy, which arranges the https certificate |
| Caddy | Pulsr adds the domain to your Caddyfile, after asking and making a backup |
| nginx | Pulsr creates a configuration file and can request a certificate with certbot |
| Nginx Proxy Manager | Pulsr shows exactly what to fill in |
| Something else | Pulsr shows the address to forward to |

Undo it with `sudo pulsr domain off`.

## Install as an app

Pulsr is a web app: on your phone or computer it opens in its own window, like a normal app. This needs a domain with https.

- **iPhone and iPad**: open Pulsr in Safari, tap **Share**, then **Add to Home Screen**
- **Android**: open Pulsr in Chrome, tap the menu, then **Install app**
- **Computer**: click the install icon in the address bar of Chrome or Edge

## Push notifications

Open **⋯ → Turn on notifications** on every device that should get them. On iPhone and iPad, add Pulsr to the home screen first and open it from there.

You get a notification when, for example, a server goes offline, a site is down, a container or service stops, a disk is almost full or a backup is too old, and again when it is solved. A problem has to last about 1.5 minutes first. Under **⋯ → Settings and notifications** you can set quiet hours and a weekly report.

If the server with the dashboard goes down, it cannot send anything itself. For that, connect a free external check, such as healthchecks.io, under **External monitoring** on the same screen.

### Telegram, ntfy and email

Under **⋯ → Settings and notifications → Other notifications** you can also receive everything through Telegram, ntfy or email. Pulsr sends a test message right away, so you know it works.

## Block IP addresses

Open a server and choose **Security → Block IP addresses**. You see who tried to log in through SSH and failed, and block them with one tap, on this server or on all of them. You can also type an address or a range, such as `203.0.113.0/24`.

Pulsr puts the block in the firewall of the server (iptables), in a list of its own. A blocked address can no longer reach SSH, websites or apps. Your own address, your own network and your servers cannot be blocked by accident. If your websites run behind a service such as Cloudflare, visitors reach the server through its addresses, so this does not stop them there.

Attackers often switch addresses. For automatic protection, use fail2ban and log in with keys only; Pulsr shows how under Security.

## Checking your sites and apps for holes

Once a day Pulsr looks at your websites from the outside: is a file such as `.env` or `.git` public, does https work, are cookies protected and which security headers are missing? Tap a site under **Sites** for the result, or choose **Check security** to check them all now. Pulsr only opens pages; it does not log in and does not try to break in. It only looks for public files on sites that run on your own servers.

Pulsr also compares the packages of your apps (`package-lock.json`, `composer.lock` and `requirements.txt`) with [osv.dev](https://osv.dev), a public database of known holes. Tap an app to see them. Only names and versions of public packages are sent. To turn this off, set `PULSR_PACKAGE_CHECK='0'` in `/opt/pulsr/.env` on that server and run `sudo pulsr restart`.

This does not find mistakes in the code of an app itself, such as a page that shows someone else's data.

## Two-factor authentication

1. Open **⋯ → Security and devices** and choose **Set up** under Two-factor authentication
2. Scan the QR code with an authenticator app, such as Google Authenticator, 1Password or iPhone Passwords
3. Enter the code to confirm

From then on, logging in takes your password and a code. Lost your phone? Run `sudo pulsr reset-2fa` on the server.

## Let someone look along

Under **⋯ → Security and devices → View-only accounts** you create an account that can see everything but change nothing: no buttons, no logs, no console and no settings.

## Let someone update one app

Does someone else work on one of your apps? With an update link they can put a new version live themselves, without an account.

1. Open the server, go to **Apps** and tap the app
2. Choose **Update link**, enter who it is for and make the link
3. Send the link and the password separately

They see a page with the name of the app, whether there is a new version, and a button to update. After an update they can also go back to the previous version; only the app goes back then, not its data. Nothing else on your server can be reached with it. You get a notification when the link is used, and withdraw it in the same place or under **⋯ → Security and devices**. Links stop working by themselves on the date you choose, and after six wrong passwords in ten minutes the link is closed for a while.

Only give a link to someone you trust: whoever can also change the code of the app can run that code on your server. Your dashboard has to be reachable for them, so [connect a domain](#connect-a-domain) first.

## Update

When there is a new version, the overview shows an **Update** button. You can also run:

```sh
sudo pulsr update
```

You only do this on the server with the dashboard. **All other servers follow by themselves**, to exactly the same version. To make it fully automatic: `sudo pulsr auto-update on`.

You only get released versions that passed the tests. What changed is in the [changelog](CHANGELOG.md).

## Commands

| Command | |
|---|---|
| `pulsr status` | what is running and at which address |
| `pulsr update` | get the latest version |
| `pulsr auto-update on\|off` | update automatically |
| `pulsr add-server` | show the command to add a server |
| `pulsr domain [name\|off]` | connect a domain |
| `pulsr password` | choose a new username and password |
| `pulsr backup [file]` | back up settings and data |
| `pulsr restore <file>` | put a backup back |
| `pulsr new-key` | replace the secret key between your servers |
| `pulsr reset-2fa` | turn off two-factor authentication |
| `pulsr console on\|off` | root console in the browser, per server |
| `pulsr language en\|nl` | change the language |
| `pulsr logs` / `pulsr restart` | follow the log / restart |
| `pulsr setup` | go through the questions again |
| `pulsr uninstall` | remove Pulsr |

Run them with `sudo`.

## Watch your backups

Pulsr can warn you when a backup is too old, or when a disk is missing. Open the server, go to **Backups and disks** and choose **Set up**.

## Back up Pulsr itself

```sh
sudo pulsr backup
```

This makes one file with all settings, charts and logins in `/opt/pulsr/data/backups`. Before every update Pulsr does this by itself and keeps the last five. Copy a backup to another machine now and then, and keep it safe: it contains keys. To move Pulsr to a new server, install it there and run `sudo pulsr restore <file>`.

## Your own apps

An app is updated with `git pull` and `docker compose up -d --build`. If the folder of an app contains a `pulsr-update.sh`, Pulsr runs that instead.

## Security

- Pulsr has access to Docker and therefore, in practice, to the whole server. The same goes for anyone who can log in. Use a strong password and two-factor authentication.
- The dashboard can also manage the servers with an agent. Keep the key in the "Add server" command secret, and use https between servers that are not on the same network.
- Did the key leak? Replace it with `sudo pulsr new-key`.
- The root console is off unless you turn it on, and has its own password.
- With `tmux` on the server, the console keeps running when you close the app or lose the connection; you come back to the same session. **End** in the console closes it for real.
- To only watch and never change anything: add `PULSR_ALLOW_ACTIONS='0'` to `/opt/pulsr/.env` and run `sudo pulsr restart`. Agents then no longer update by themselves.
- Passwords are stored as a hash only. After 6 failed attempts, logging in is blocked for ten minutes.
- Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Contributing

Help and translations are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Pulsr is available under the [MIT license](LICENSE).

# Pulsr

[English](README.md) · **Nederlands**

Eén pagina die al je Linux-servers in de gaten houdt. Je installeert het met één opdracht, beantwoordt een paar vragen, en Pulsr zoekt zelf uit wat er draait.

![Overzicht van Pulsr](docs/overview.png)

## Installeren

Op de server die het dashboard krijgt:

```sh
curl -fsSL https://raw.githubusercontent.com/jauwkoost/pulsr/main/install.sh | sudo bash
```

De installer vraagt naar:

1. De taal: Engels of Nederlands
2. Of je meerdere servers hebt, en hoe deze server heet
3. Een gebruikersnaam en wachtwoord (druk op Enter voor `admin` / `admin`)
4. De poort, en of je een domein wilt koppelen
5. Of je een root-console in de browser wilt toestaan, en automatisch bijwerken

Aan het eind zie je het adres. **Log meteen in als je `admin` / `admin` hebt gelaten:** Pulsr laat je dan eerst een eigen wachtwoord kiezen voordat je iets te zien krijgt. Tot die tijd kan iedereen die bij het adres kan dat in jouw plaats doen.

Je hebt een Linux-server met root-toegang nodig. Git, curl en Docker worden geïnstalleerd als ze ontbreken. Systeemupdates vanuit het dashboard werken op Debian en Ubuntu; de rest werkt ook op andere distributies.

## Wat Pulsr zelf vindt

- **Belasting**: processor, geheugen, netwerk en de zwaarste processen
- **Opslag**: elke gekoppelde schijf, een voorspelling wanneer hij vol is, en de schijfgezondheid (SMART)
- **Apps**: alle Docker-containers en compose-projecten, met logboek en knoppen om te herstarten en bij te werken
- **Websites**: domeinen uit Caddy, nginx, Apache, Traefik en Nginx Proxy Manager, elke minuut gecontroleerd, ook het certificaat
- **Diensten**: draaiende systemd-diensten, met een melding als er een mislukt
- **Beveiliging**: open poorten, firewall, SSH-instellingen, fail2ban, mislukte inlogpogingen en updates die klaarstaan

Andere websites voeg je toe bij **Sites → Site toevoegen**.

## Meerdere servers

De eerste server krijgt het dashboard. Elke andere server krijgt een kleine agent die zelf verbinding maakt met het dashboard, dus daar hoeft geen poort open.

1. Staan de servers niet in hetzelfde netwerk, [koppel dan eerst een domein](#een-domein-koppelen). De verbinding is dan versleuteld.
2. Open in Pulsr **⋯ → Server toevoegen** en kopieer de opdracht. Op de server zelf toont `sudo pulsr add-server` dezelfde opdracht.
3. Log met SSH in op de andere server, plak de opdracht en beantwoord de vragen.

Binnen een minuut staat de server in het dashboard. Herhaal dit voor elke server.

## Een domein koppelen

```sh
sudo pulsr domain
```

Pulsr loopt de stappen met je door:

1. Maak bij je domeinbeheer een **A-record** dat bijvoorbeeld `pulsr.voorbeeld.nl` naar het IP-adres laat wijzen dat Pulsr toont. Pulsr controleert of het werkt.
2. Staat de server thuis? Stuur dan in je router de poorten **80** en **443** door naar deze server.
3. Pulsr kijkt welke webserver je gebruikt:

| Op je server | Wat er gebeurt |
|---|---|
| Nog niets | Pulsr start Caddy, die het https-certificaat regelt |
| Caddy | Pulsr zet het domein in je Caddyfile, nadat het dat vraagt en een reservekopie maakt |
| nginx | Pulsr maakt een configuratiebestand en kan met certbot een certificaat aanvragen |
| Nginx Proxy Manager | Pulsr toont precies wat je moet invullen |
| Iets anders | Pulsr toont het adres waar je naar moet doorsturen |

Ongedaan maken: `sudo pulsr domain off`.

## Als app installeren

Pulsr is een webapp: op je telefoon of computer opent het in een eigen venster, net als een gewone app. Hiervoor is een domein met https nodig.

- **iPhone en iPad**: open Pulsr in Safari, tik op **Deel** en dan op **Zet op beginscherm**
- **Android**: open Pulsr in Chrome, tik op het menu en dan op **App installeren**
- **Computer**: klik op het installatie-icoon in de adresbalk van Chrome of Edge

## Pushmeldingen

Kies **⋯ → Meldingen aanzetten** op elk apparaat dat ze moet krijgen. Zet Pulsr op iPhone en iPad eerst op het beginscherm en open het daarvandaan.

Je krijgt bijvoorbeeld een melding als een server offline gaat, een site plat ligt, een container of dienst stopt, een schijf bijna vol is of een back-up te oud is, en nog een als het is opgelost. Een probleem moet eerst ongeveer anderhalve minuut duren. Bij **⋯ → Instellingen en meldingen** stel je stille uren en een weekoverzicht in.

Valt de server met het dashboard uit, dan kan die zelf niets meer sturen. Koppel daarvoor een gratis externe controle, zoals healthchecks.io, bij **Externe bewaking** op hetzelfde scherm.

## Tweestapsverificatie

1. Open **⋯ → Beveiliging en apparaten** en kies **Instellen** bij Tweestapsverificatie
2. Scan de QR-code met een authenticator-app, zoals Google Authenticator, 1Password of iPhone Wachtwoorden
3. Vul de code in om te bevestigen

Vanaf dan log je in met je wachtwoord en een code. Telefoon kwijt? Voer `sudo pulsr reset-2fa` uit op de server.

## Bijwerken

Is er een nieuwe versie, dan staat er een knop **Bijwerken** op het overzicht. Of voer uit:

```sh
sudo pulsr update
```

Dat doe je alleen op de server met het dashboard. **Alle andere servers volgen vanzelf**, naar precies dezelfde versie. Helemaal automatisch: `sudo pulsr auto-update on`.

## Opdrachten

| Opdracht | |
|---|---|
| `pulsr status` | wat er draait en op welk adres |
| `pulsr update` | nieuwste versie ophalen |
| `pulsr auto-update on\|off` | automatisch bijwerken |
| `pulsr add-server` | de opdracht tonen om een server toe te voegen |
| `pulsr domain [naam\|off]` | een domein koppelen |
| `pulsr password` | een nieuwe gebruikersnaam en wachtwoord kiezen |
| `pulsr reset-2fa` | tweestapsverificatie uitzetten |
| `pulsr console on\|off` | root-console in de browser, per server |
| `pulsr language en\|nl` | de taal wijzigen |
| `pulsr logs` / `pulsr restart` | logboek volgen / herstarten |
| `pulsr setup` | de vragen opnieuw doorlopen |
| `pulsr uninstall` | Pulsr verwijderen |

Zet er `sudo` voor.

## Back-ups en andere instellingen

Pulsr kan waarschuwen als een back-up te oud is. Zet hem in `/opt/pulsr/data/config.json` op de server waar de back-up staat:

```json
{
  "backups": [
    { "name": "Mijn app", "path": "/srv/mijn-app/backups/*", "max_age_hours": 30 }
  ]
}
```

In [config.sample.json](config.sample.json) staan alle opties. Wijzigingen werken binnen een minuut.

Een app wordt bijgewerkt met `git pull` en `docker compose up -d --build`. Staat er een `pulsr-update.sh` in de map van een app, dan voert Pulsr die uit.

## Veiligheid

- Pulsr heeft toegang tot Docker en daarmee in de praktijk tot de hele server. Dat geldt ook voor iedereen die kan inloggen. Gebruik een sterk wachtwoord en tweestapsverificatie.
- Het dashboard kan ook de servers met een agent beheren. Houd de sleutel in de opdracht van "Server toevoegen" geheim, en gebruik https tussen servers die niet in hetzelfde netwerk staan.
- De root-console staat uit tot je hem aanzet, en heeft een eigen wachtwoord.
- Alleen kijken en nooit iets wijzigen: zet `PULSR_ALLOW_ACTIONS='0'` in `/opt/pulsr/.env` en voer `sudo pulsr restart` uit. Agents werken zichzelf dan niet meer bij.
- Wachtwoorden worden alleen versleuteld (als hash) bewaard. Na 6 foute pogingen is inloggen tien minuten geblokkeerd.

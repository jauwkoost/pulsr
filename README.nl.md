# Pulsr

[English](README.md) · **Nederlands**

[![Tests](https://github.com/jauwkoost/pulsr/actions/workflows/test.yml/badge.svg)](https://github.com/jauwkoost/pulsr/actions/workflows/test.yml) [![Versie](https://img.shields.io/github/v/release/jauwkoost/pulsr?label=versie)](https://github.com/jauwkoost/pulsr/releases) [![Licentie: MIT](https://img.shields.io/badge/licentie-MIT-blue)](LICENSE)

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
- **Apps**: alle Docker-containers en compose-projecten, met logboek en knoppen om te herstarten en bij te werken. Blijft een container herstarten, dan zie je wat er in het logboek staat
- **Grote updates**: een waarschuwing als een container naar een nieuwe hoofdversie dreigt te gaan, bijvoorbeeld van 2 naar 3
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

Is een server voorgoed weg? Voer daar `sudo pulsr uninstall` uit, open de server na een minuut in Pulsr en kies **Deze server verwijderen**.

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

### Telegram, ntfy en e-mail

Bij **⋯ → Instellingen en meldingen → Andere meldingen** kun je alles ook via Telegram, ntfy of e-mail krijgen. Pulsr stuurt meteen een testbericht, zodat je weet dat het werkt.

## IP-adressen blokkeren

Open een server en kies **Beveiliging → IP-adressen blokkeren**. Je ziet wie via SSH probeerde in te loggen en blokkeert ze met één tik, op deze server of op allemaal. Je kunt ook zelf een adres of bereik invullen, zoals `203.0.113.0/24`.

Pulsr zet de blokkade in de firewall van de server (iptables), in een eigen lijst. Een geblokkeerd adres kan niet meer bij SSH, websites of apps. Je eigen adres, je eigen netwerk en je servers kun je niet per ongeluk blokkeren. Staan je websites achter een dienst als Cloudflare, dan komen bezoekers binnen via die adressen en houdt dit ze daar niet tegen.

Aanvallers wisselen vaak van adres. Gebruik voor automatische bescherming fail2ban en log alleen in met sleutels; Pulsr laat bij Beveiliging zien hoe.

## Je sites en apps controleren op lekken

Pulsr bekijkt je websites elke dag van buitenaf: staat een bestand als `.env` of `.git` openbaar, werkt https, zijn cookies beschermd en welke beveiligingsheaders ontbreken er? Tik bij **Sites** op een site voor het resultaat, of kies **Beveiliging controleren** om alles nu te controleren. Pulsr opent alleen pagina's; het logt niet in en probeert niet in te breken. Naar openbare bestanden zoekt het alleen bij sites die op je eigen servers draaien.

Pulsr vergelijkt ook de pakketten van je apps (`package-lock.json`, `composer.lock` en `requirements.txt`) met [osv.dev](https://osv.dev), een openbare database met bekende lekken. Tik op een app om ze te zien. Alleen namen en versies van openbare pakketten worden verstuurd. Uitzetten: zet `PULSR_PACKAGE_CHECK='0'` in `/opt/pulsr/.env` op die server en voer `sudo pulsr restart` uit.

Fouten in de code van een app zelf, zoals een pagina die gegevens van een ander toont, vindt dit niet.

## Tweestapsverificatie

1. Open **⋯ → Beveiliging en apparaten** en kies **Instellen** bij Tweestapsverificatie
2. Scan de QR-code met een authenticator-app, zoals Google Authenticator, 1Password of iPhone Wachtwoorden
3. Vul de code in om te bevestigen

Vanaf dan log je in met je wachtwoord en een code. Telefoon kwijt? Voer `sudo pulsr reset-2fa` uit op de server.

## Iemand laten meekijken

Bij **⋯ → Beveiliging en apparaten → Meekijkaccounts** maak je een account dat alles kan zien maar niets kan wijzigen: geen knoppen, logboeken, console of instellingen.

## Iemand één app laten bijwerken

Werkt iemand anders aan een van je apps? Met een updatelink zet diegene zelf een nieuwe versie live, zonder account.

1. Open de server, ga naar **Apps** en tik op de app
2. Kies **Updatelink**, vul in voor wie hij is en maak de link
3. Stuur de link en het wachtwoord apart van elkaar

Die persoon ziet een pagina met de naam van de app, of er een nieuwe versie is, en een knop om bij te werken. Na een update kan diegene ook terug naar de vorige versie; dan gaat alleen de app terug, niet de gegevens. Verder is er niets op je server mee te bereiken. Je krijgt een melding als de link wordt gebruikt en trekt hem in op dezelfde plek, of bij **⋯ → Beveiliging en apparaten**. Links stoppen vanzelf op de datum die je kiest, en na zes foute wachtwoorden in tien minuten gaat de link even op slot.

Geef een link alleen aan iemand die je vertrouwt: wie ook de code van de app mag wijzigen, kan die code op je server laten draaien. Je dashboard moet voor diegene bereikbaar zijn, dus [koppel eerst een domein](#een-domein-koppelen).

## Bijwerken

Is er een nieuwe versie, dan staat er een knop **Bijwerken** op het overzicht. Of voer uit:

```sh
sudo pulsr update
```

Dat doe je alleen op de server met het dashboard. **Alle andere servers volgen vanzelf**, naar precies dezelfde versie. Helemaal automatisch: `sudo pulsr auto-update on`.

Je krijgt alleen uitgebrachte versies die door de tests zijn gekomen. Wat er verandert, staat bij de [wijzigingen](CHANGELOG.nl.md).

## Opdrachten

| Opdracht | |
|---|---|
| `pulsr status` | wat er draait en op welk adres |
| `pulsr update` | nieuwste versie ophalen |
| `pulsr auto-update on\|off` | automatisch bijwerken |
| `pulsr add-server` | de opdracht tonen om een server toe te voegen |
| `pulsr domain [naam\|off]` | een domein koppelen |
| `pulsr password` | een nieuwe gebruikersnaam en wachtwoord kiezen |
| `pulsr backup [bestand]` | back-up maken van instellingen en gegevens |
| `pulsr restore <bestand>` | een back-up terugzetten |
| `pulsr new-key` | de geheime sleutel tussen je servers vervangen |
| `pulsr reset-2fa` | tweestapsverificatie uitzetten |
| `pulsr console on\|off` | root-console in de browser, per server |
| `pulsr language en\|nl` | de taal wijzigen |
| `pulsr logs` / `pulsr restart` | logboek volgen / herstarten |
| `pulsr setup` | de vragen opnieuw doorlopen |
| `pulsr uninstall` | Pulsr verwijderen |

Zet er `sudo` voor.

## Je back-ups in de gaten houden

Pulsr kan waarschuwen als een back-up te oud is of een schijf ontbreekt. Open de server, ga naar **Back-ups en schijven** en kies **Instellen**.

## Een back-up van Pulsr zelf

```sh
sudo pulsr backup
```

Dit maakt één bestand met alle instellingen, grafieken en logins in `/opt/pulsr/data/backups`. Voor elke update doet Pulsr dit vanzelf en hij bewaart de laatste vijf. Kopieer af en toe een back-up naar een andere computer en bewaar hem veilig: er staan sleutels in. Wil je Pulsr verhuizen, installeer het dan op de nieuwe server en voer `sudo pulsr restore <bestand>` uit.

## Je eigen apps

Een app wordt bijgewerkt met `git pull` en `docker compose up -d --build`. Staat er een `pulsr-update.sh` in de map van een app, dan voert Pulsr die uit.

## Veiligheid

- Pulsr heeft toegang tot Docker en daarmee in de praktijk tot de hele server. Dat geldt ook voor iedereen die kan inloggen. Gebruik een sterk wachtwoord en tweestapsverificatie.
- Het dashboard kan ook de servers met een agent beheren. Houd de sleutel in de opdracht van "Server toevoegen" geheim, en gebruik https tussen servers die niet in hetzelfde netwerk staan.
- Is de sleutel gelekt? Vervang hem met `sudo pulsr new-key`.
- De root-console staat uit tot je hem aanzet, en heeft een eigen wachtwoord.
- Staat `tmux` op de server, dan loopt de console door als je de app sluit of de verbinding wegvalt; je komt terug in dezelfde sessie. **Beëindigen** in de console sluit hem echt af.
- Alleen kijken en nooit iets wijzigen: zet `PULSR_ALLOW_ACTIONS='0'` in `/opt/pulsr/.env` en voer `sudo pulsr restart` uit. Agents werken zichzelf dan niet meer bij.
- Wachtwoorden worden alleen versleuteld (als hash) bewaard. Na 6 foute pogingen is inloggen tien minuten geblokkeerd.
- Een lek gevonden? Zie [SECURITY.md](SECURITY.md).

## Meehelpen

Hulp en vertalingen zijn welkom, zie [CONTRIBUTING.md](CONTRIBUTING.md). Pulsr is beschikbaar onder de [MIT-licentie](LICENSE).

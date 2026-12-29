# Wijzigingen

[English](CHANGELOG.md)

## 1.5.0

**Nieuw**
- Beveiligingscontrole van je websites, elke dag en met een knop bij **Sites**: bestanden die niet openbaar mogen zijn (zoals `.env` en `.git`), https, cookies en beveiligingsheaders. Je krijgt een melding als een bestand met mogelijke geheimen openbaar staat
- Bekende lekken in de pakketten van je apps (npm, Composer en pip), zichtbaar als je op een app tikt. Pulsr stuurt hiervoor namen en versies van openbare pakketten naar osv.dev. Uitzetten kan met `PULSR_PACKAGE_CHECK='0'` in `/opt/pulsr/.env`

## 1.4.0

**Nieuw**
- De console heeft knoppen voor Ctrl+O en Ctrl+X, zodat je op je telefoon een bestand in nano kunt opslaan en sluiten

## 1.3.1

**Opgelost**
- Pushmeldingen mislukten op elk apparaat ("Missing 'sub' from claims"): het contactadres voor de pushdiensten is nu altijd geldig, ook als `PULSR_PUSH_CONTACT` een pad bevat

## 1.3.0

**Nieuw**
- De console loopt door als je de app sluit, je telefoon vergrendelt of de verbinding wegvalt (als `tmux` op de server staat). Open hem opnieuw en je bent terug in dezelfde sessie, met wat er intussen gebeurde. **Beëindigen** sluit de sessie echt af

## 1.2.0

**Nieuw**
- Met een updatelink kun je ook terug naar de vorige versie. Dat werkt ook met links die je al had gemaakt

## 1.1.0

**Nieuw**
- Updatelinks: geef iemand een link en een wachtwoord om één app met één knop bij te werken, zonder account. Je krijgt een melding als hij wordt gebruikt en kunt de link altijd intrekken

## 1.0.0

De eerste officiële versie.

**Nieuw**
- IP-adressen blokkeren in de firewall, op één server of op allemaal, direct vanuit de lijst met mislukte SSH-logins
- Servers die offline gaan blijven zichtbaar, ook na een herstart van het dashboard, en je kunt ze verwijderen
- Blijft een container herstarten, dan toont Pulsr wat er in het logboek staat
- Waarschuwing als er een grote nieuwe versie van een container klaarstaat (bijvoorbeeld van 2 naar 3)
- Back-ups en schijven instellen op het scherm in plaats van in een bestand
- Meldingen via Telegram, ntfy en e-mail
- Meekijkaccounts
- `pulsr backup` en `pulsr restore`; voor elke update wordt vanzelf een back-up gemaakt
- `pulsr new-key` vervangt de geheime sleutel tussen je servers
- Wat er nieuw is, zichtbaar bij de updateknop

**Gewijzigd**
- Pulsr volgt nu uitgebrachte versies in plaats van elke wijziging
- Updates halen een kant-en-klaar image op en hoeven niet meer op je server gebouwd te worden
- `pulsr update` en `pulsr restart` werken ook vanuit de console in Pulsr
- De balken op de telefoon blijven op hun plek na gebruik van het toetsenbord

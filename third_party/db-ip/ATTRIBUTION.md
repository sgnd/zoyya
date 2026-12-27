# DB-IP IP to Country Lite

The deb and rpm of Zoyya carry DB-IP's IP to Country Lite database, as
`/usr/share/zoyya/dbip-country-lite.mmdb`. `zoyya connection list --group
country` reads it. The month the packages carry and its SHA-256 are in
`packaging/country.lock`. The file is not in this repository:
`packaging/country.sh` downloads it when the packages are built.

## Credit

IP Geolocation by DB-IP: <https://db-ip.com>

## Licence

The database is licensed under the Creative Commons Attribution 4.0
International License (CC BY 4.0). Its legal code is `LICENSE` in this
folder, from <https://creativecommons.org/licenses/by/4.0/legalcode.txt>.
Zoyya ships the file as DB-IP publishes it, unchanged apart from the gzip
it is downloaded in.

## DB-IP's terms, as its download page states them

Read at <https://db-ip.com/db/download/ip-to-country-lite> on 2026-12-27:

> The free IP to Country Lite database by DB-IP is licensed under a
> Creative Commons Attribution 4.0 International License.
>
> You are free to use this IP to Country Lite database in your
> application, provided you give attribution to DB-IP.com for the data.
>
> In the case of a web application, you must include a link back to
> DB-IP.com on pages that display or use results from the database.

The link DB-IP gives for that is
`<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>`. Zoyya shows
the same credit, with the address, under every country view of
`zoyya connection list`, in its JSON as `credit`, in `zoyya doctor`, in
`zoyya schema`, in `THIRD_PARTY_NOTICES` and in the README.

## What a country means

A country in this database is where an address block is registered or
routed, not where a person or a device is.

# Sudorgin XML-RPC IP Ban

A small WordPress plugin that bans the IP address sending requests to `xmlrpc.php`.

It starts in trial mode: it lists the addresses and blocks nobody. You switch banning on after you have checked the list and your own address.

- Bans for a POST request to `xmlrpc.php`, 30 days by default, up to 2000 addresses.
- Never ban list with IPv4 and IPv6 addresses and ranges. IPv6 is banned as a /64 network.
- Does not ban local addresses, the server's own address if PHP knows it, or Cloudflare. Reads `X-Forwarded-For` only from proxies you name.
- Writes no files and sends no requests to other services.
- English, Russian and Ukrainian.

The WordPress mobile app works through XML-RPC: using it bans the address of your phone, and one address can belong to many people.

A page cache can still serve a banned address a ready copy of a page. The full list of limits is in [readme.txt](readme.txt).

## Install

1. Download `sudorgin-xmlrpc-ip-ban.zip` from the latest release.
2. In WordPress open Plugins, Add Plugin, Upload Plugin, choose the zip and activate it.
3. Open Settings, XML-RPC IP Ban.

WordPress 6.0 or newer, PHP 7.4 or newer.

## Locked out?

Add `define( 'SXBAN_DISABLE', true );` to `wp-config.php`, clear the lists on the settings page and remove the line. Or rename the plugin folder over FTP, open Plugins in the admin, rename it back and activate the plugin. Renaming alone does not remove bans.

## Questions

In the comments under [the article about the plugin](https://sudorgin.net/blog/xmlrpc-php-ip-ban/).

## License

GPL-2.0-or-later. Author: [Valerii Sudorgin](https://sudorgin.net/).

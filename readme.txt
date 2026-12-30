=== Sudorgin XML-RPC IP Ban ===
Contributors: sudorgin
Tags: xml-rpc, brute force, security, ip ban
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Bans the IP address that sends requests to xmlrpc.php. Starts in trial mode, so you see the addresses before anything is blocked.

== Description ==

xmlrpc.php is the old remote access point of WordPress, and password guessing bots like it. This plugin takes the address that sends a request there and closes the site to it for the time you choose.

After activation the plugin is in trial mode: it lists the addresses and blocks nobody. Look at the list, compare your own address, then switch banning on in Settings, XML-RPC IP Ban.

= What it does =

* In banning mode answers 403 to requests for xmlrpc.php, except from the never ban list and the server's own address, and answers 403 to a banned address on every page WordPress builds.
* Bans for a POST request without an Origin header. A browser visit to xmlrpc.php gets 403 and bans nobody.
* Bans for 30 days by default. You set the number of days, 0 means no end.
* Keeps up to 2000 addresses by default. The oldest one leaves when the list is full.
* Has a never ban list for addresses and ranges, IPv4 and IPv6.
* Does not block a logged-in administrator on the pages of the site, even if their address is banned. WordPress ignores cookies on xmlrpc.php, so a request there counts like any other.
* Never bans local addresses, the server's own address if PHP knows it, Cloudflare and your trusted proxies. Behind NAT or in a container add the public address of the server to the never ban list. In banning mode local, Cloudflare and unknown addresses still get 403 on xmlrpc.php.
* Bans an IPv6 visitor as the whole /64 network.
* In banning mode removes the X-Pingback header and the RSD link, so that other sites are not invited to xmlrpc.php.
* Stores its data in a few options of your database. It writes no files and sends no requests to other services.

= What it does not do =

* A page cache or Cloudflare can still give a banned address a ready copy of a page, because the copy is served before the plugin runs.
* It does not protect the login form wp-login.php from password guessing.
* It is not a firewall and does not fix vulnerabilities. Keep WordPress up to date.
* If you do not need XML-RPC at all and nobody has to be banned, a web server rule that closes xmlrpc.php is simpler.

= Before you switch banning on =

* The WordPress mobile app works through XML-RPC: using it bans the address of your phone. One address can belong to many people (mobile network, office, VPN), and the ban closes the site to all of them.
* Jetpack and other services work through XML-RPC too. A request from them bans their address. Add the addresses to the never ban list or stay in trial mode.
* A home or mobile address changes over time. The old one in the never ban list does not protect the new one.
* Pingbacks from other sites also come to xmlrpc.php, so those sites get banned.
* If your site is behind a proxy or load balancer, the server may see the proxy instead of the visitor. The settings page warns you when it notices proxy headers. Let the server pass the real address, or add your proxy to the trusted list.
* If the site is behind Cloudflare and the server does not pass the real visitor address, the plugin bans nobody. In banning mode it still refuses xmlrpc.php, to Jetpack too.

= If you lock yourself out =

Add this line to wp-config.php, above the line that says to stop editing:

`define( 'SXBAN_DISABLE', true );`

Then press Clear the lists on the settings page and remove the line. Bans stay saved while the line is there.

Or use FTP, in this order:

1. Rename the folder `wp-content/plugins/sudorgin-xmlrpc-ip-ban`. The site opens.
2. Open Plugins in the admin, so that WordPress switches the missing plugin off.
3. Give the folder its name back and activate the plugin. It starts in trial mode with empty lists.

Renaming the folder and back without these steps does not remove bans.

= About the author =

Made by Valerii Sudorgin, WordPress developer and SEO specialist.

* [Article about this plugin, with the latest version](https://sudorgin.net/blog/xmlrpc-php-ip-ban/). Questions go to the comments under it.
* [sudorgin.net](https://sudorgin.net/) - articles and other free tools
* [Telegram channel about SEO and WordPress](https://t.me/sudorgin_seo)
* [YouTube](https://www.youtube.com/@valerii-sudorgin) and [TikTok](https://www.tiktok.com/@val_sud)
* [LinkedIn](https://www.linkedin.com/in/valerii-sudorgin) and [GitHub](https://github.com/kinogrant)
* [Message me in Telegram](https://t.me/kinogrant)

== Installation ==

1. Save the zip file. Do not unpack it.
2. In the admin open Plugins, Add Plugin, and press Upload Plugin at the top.
3. Choose the zip file, press Install Now, then Activate Plugin.
4. Open Settings, XML-RPC IP Ban. The plugin is in trial mode.
5. After a day or two look at the list of addresses. Compare "Your address" with any "what is my IP" service.
6. Choose Banning, tick the confirmation and save. Your address is added to the never ban list, for IPv6 the whole /64 network.

== Frequently Asked Questions ==

= How do I check that it works? =

In trial mode send a POST request from a connection that is not in the never ban list, for example from a phone without Wi-Fi: `curl -X POST https://example.com/xmlrpc.php`. The address must appear in the list on the settings page. Do not test your own address in banning mode unless you have FTP access at hand.

= Why was nothing banned after I opened xmlrpc.php in a browser? =

Opening the address is a GET request. It gets 403 in banning mode, but it bans nobody: otherwise a foreign page with a hidden image could ban its visitors.

= What happens when I deactivate the plugin? =

All bans are removed at once. The settings stay. Deleting the plugin removes the settings too.

= Does it work on multisite? =

Yes. Each site keeps its own settings and lists.

== Changelog ==

= 1.0.0 - 2026-12-30 =
* First public release.

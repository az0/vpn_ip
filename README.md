# Network Addresses for VPN and Proxy Services

This repository contains lists of hostnames and IP addresses for various VPNs (e.g., ProtonVPN, Windscribe, Browsec, VeePN, Hoxx) as well as some proxies. The repository is useful for network administrators, security professionals, and security researchers.

This repository provides these lists:

* **hostname.txt**: A unique list of hostnames that have at least one valid IP address.
* **adguard.txt**: Like `hostname.txt` but in [Adguard format](https://adguard-dns.io/kb/general/dns-filtering-syntax/?utm_medium=ui) which significantly reduces file size while generalizing to new subdomain names.
* **ip.txt**: IP addresses only for the servers that actually serve as VPNs.

Efforts have been made to avoid blocking the IP addresses of general-purpose sites, currently Cloudflare and Shopify. If another non-VPN site is blocked, open an issue.

## How to use

For comprehensive blocking of VPNs, set up filtering at two levels.

First, use `hostname.txt` or `adguard.txt` to block hostname resolution at your DNS server (e.g., [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome), [Pi-hole](https://pi-hole.net/)). For use certain systems like dnsmasq or the Linux `/etc/hosts` file, you will need to convert it.

Second, use `ip.txt` in the router (e.g., ipset or OpenWRT ipban) to reject the forwarding based on IP address. 

### DNS bypass

A complementary approach is to manage DNS resolution at the network router:

* Block DNS resolution of known DNS resolvers (e.g., [hagezi's DNS bypass list](https://github.com/hagezi/dns-blocklists/?tab=readme-ov-file#bypass)).
* Reject forwarding to the IP addresses of DNS providers (e.g., [dibdot's DoH list](https://github.com/dibdot/DoH-IP-blocklists) with ipban).
* Reject forwarding of TCP and UDP ports 53 and 853 or redirect them to your DNS resolver.

## Download

View and download the latest data files here. Use the Download URL for automatic updates.

| File | Download URL |
|------|---------|
| `hostname.txt` | [Download](http://az0-vpnip-public.oooninja.com/hostname.txt) |
| `adguard.txt` | [Download](http://az0-vpnip-public.oooninja.com/adguard.txt) |
| `ip.txt` | [Download](http://az0-vpnip-public.oooninja.com/ip.txt) |

## Scheduled updates

`update.sh` stops if dependency installation or deterministic tests fail.
Live DNS tests run separately and report warnings because network filters
can change DNS answers. GitHub Actions updates the inputs only. The
publication job also builds the three output lists.

Each collector runs on a temporary copy of the inputs. A failed collector
leaves its files intact and produces a warning. A successful check with no
changes counts as a success. If all collectors fail, the update stops.

An empty list or a drop of more than 25% in data lines rejects a collector's
changes. The same check on any final list stops publication of the entire
batch. The comparison uses the last published lists from R2, then local
copies if downloads fail. On a clean checkout during an outage, the
fallback counts in `update.py` provide a baseline. Review the counts and
source changes before adjusting the threshold for an intentional reduction.

### Rotating Hoxx and SetupVPN hostnames

The API collector tracks absence from upstream independently of DNS.
In `data/input/hostname_ip/hoxx_api.txt` and `setupvpn_api.txt`, a comment
such as `# missing_since=2026-12-01` marks the first UTC date a rotating
hostname was missing. A complete refresh on or after December 8 can remove
it. Seeing it again clears the comment. A failed or incomplete mirror
prevents new missing dates and removals for that provider during that run.

Each provider's `expiration` settings in `data/get_addresses_via_api.json`
specify the retention period, label lengths, and permanent label pattern.
Only four- or five-character alphanumeric labels directly under a domain
listed as `||domain^` in the provider's section of
`data/input/hostname_only/misc.txt` qualify. Numbered account, user, and
www labels are protected according to the provider's pattern.

GitHub Actions commits the dates with the inputs. If expiration would
shrink an input by more than 25%, the collector warns and keeps the dated
entries for review while still accepting new observations. Review the
first large cleanup separately before removing those entries.

## Related

* [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn): IP addresses of VPN networks

## License

Copyright (C) 2023-2024 by Andrew Ziem.

This repository is licensed under the terms of the [GNU General Public License version 3 or later](LICENSE).

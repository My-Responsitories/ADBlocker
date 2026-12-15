# ADBlocker

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

ADBlocker blocks ads and trackers in Android apps using standard browser filter
lists such as EasyList, uBlock Origin, and AdGuard. One Rust filtering engine
runs locally on your device, either as a root module or as a local VPN, inside
a single APK. You can filter selected apps or all personal apps across DNS,
HTTPS URLs, and web page elements. ADBlocker downloads only the lists you
subscribe to and sends no telemetry.

Root mode does not modify `/system`, uses no `post-fs-data` script or SELinux
rules, and fails open: if the daemon stops, traffic returns to Android's normal
network path. It leaves Android's VPN slot free and keeps each app's UID and
routing mark, so another VPN app or firewall can still apply per-app rules.
Without root, VPN mode runs the same engine over a local VPN and can forward
filtered traffic to a SOCKS5 or HTTP CONNECT proxy.

<p>
  <img src="android/feature/overview/impl/src/test/screenshots/Overview_phone.png" width="200" alt="Overview: filtering status and requests blocked today">
  <img src="android/feature/apps/impl/src/test/screenshots/AppsAll_phone.png" width="200" alt="Apps: a switch for each app">
  <img src="android/feature/filters/impl/src/test/screenshots/Filters_phone.png" width="200" alt="Filters: subscribed lists and their rule counts">
  <img src="android/feature/activity/impl/src/test/screenshots/Activity_phone.png" width="200" alt="Activity: recorded requests, blocked and allowed">
</p>

## Root mode vs. VPN mode

ADBlocker selects root mode when root access is available and VPN mode
otherwise. You can switch between them in **Settings**.

| | Root mode | VPN mode |
| --- | --- | --- |
| Best for | Rooted devices, especially alongside another VPN app or when filtering apps that ignore user certificates | Devices without root |
| Requirements | Android 12+, GKI kernel 5.10+, root | Android 10+, no root |
| Other VPNs and proxies | Android VPN slot stays free; per-app VPN and firewall rules keep working | Uses Android's VPN slot; supports outbound SOCKS5 and HTTP CONNECT proxy chaining |
| HTTPS URL filtering | Mounts a private local CA only inside filtered personal app processes (excluded and system apps never see it); work apps need the profile admin to install the CA | Works in apps that trust user certificates once you install the local CA; other apps still get domain filtering |
| DNS filtering | Plain DNS from filtered apps, plus optional DoT/DoH upstream, CNAME uncloaking, and optional TCP 853 fallback | Virtual resolver with optional DoT/DoH upstream, plus app-directed plain DNS on port 53. Both support CNAME uncloaking. |
| Certificate pinning | Falls back to domain filtering; the same APK includes an optional LSPosed/Vector hook | Falls back to domain filtering |
| Data usage attribution | Counted per app | Counted under ADBlocker |

## Requirements

Both modes require a 64-bit ARM (`arm64`) or x86 (`x86_64`) device.

- **Root mode**: Android 12 or later, a GKI kernel (5.10 or newer), and root
  access, for example via [KernelSU](https://kernelsu.org),
  [Magisk](https://github.com/topjohnwu/Magisk), or
  [APatch](https://apatch.dev). With other root solutions, ADBlocker starts
  root mode itself on boot (enable auto-start if your ROM restricts background
  boot launches).
- **VPN mode**: Android 10 or later.

## Installation

1. Download `adblocker-<version>.apk` from
   [Releases](https://github.com/lihenggui/ADBlocker/releases) and install it.
2. Open ADBlocker and pick the apps and filter lists you want.
   - **With root**: ADBlocker sets up root mode directly. Filtering starts
     immediately without rebooting and restarts automatically after each boot.
   - **Without root**: ADBlocker switches to VPN mode and asks for VPN
     permission. Domain and DNS filtering work right away; installing the local
     CA for HTTPS URL filtering is optional.

To build from source, see [CONTRIBUTING.md](CONTRIBUTING.md#building).

> **MIUI / HyperOS note:** Some ROMs hide installed apps until ADBlocker is
> granted permission to read the app list. Onboarding and **Apps** prompt for
> this permission and link straight to system settings. In VPN mode, **All
> apps** can only filter apps visible to ADBlocker.

### Installing as a root module

`adblocker-<version>.apk.zip` is the exact same package under a second filename
for root managers. Flash it in KernelSU, Magisk, or APatch if you prefer to
manage root mode inside your root manager; this also attempts to install the
app.

- **KernelSU** applies the module immediately.
- **Magisk** and **APatch** apply it after a reboot. If you open ADBlocker
  before rebooting, it sets up root mode on its own, and the flashed module
  takes over with the same settings after the restart.

### Updating

Install the new APK over the existing app and open ADBlocker to update root
mode. If you installed ADBlocker as a root manager module, you can also flash
the new `.apk.zip` directly in your root manager.

### Uninstalling

- **Root mode (app-managed)**: Open **Settings › Remove root mode** before
  uninstalling the app. This stops filtering and deletes the local certificate
  authority (CA) and all module data.
  - If you uninstall the app first, filtering stops within about a minute. On
    KernelSU, Magisk, or APatch, leftover files and data are cleaned up on the
    next reboot. With other root providers, those files (including the CA) stay
    behind unless removed in Settings first.
- **Root mode (root manager module)**: Remove the module in your root manager
  and reboot, then uninstall the app.
- **Work profile CA**: Ask the work profile administrator to remove any CA
  installed for work apps.
- **VPN mode**: If you installed ADBlocker's certificate, open **Settings ›
  Remove the certificate** before uninstalling. Uninstalling deletes the
  private key and app data, while Android keeps the certificate in the user
  store separately.

## Usage

- **Overview**: Check filtering status and blocked counts, pause or resume
  filtering, and download any enabled list that has not been fetched yet.
- **Apps**: Choose **Chosen apps** (default), **User apps**, or **All apps**
  under **Filtering scope**, check how each app is filtered, and open any
  filtered app to turn HTTPS URL filtering or page element hiding on or off for
  that app alone. In **User apps** (user-installed personal apps only) and
  **All apps**, newly installed matching personal apps are filtered
  automatically; use **Exclude** or **Include** for exceptions. ADBlocker
  itself and system UIDs are never filtered, and work apps always use
  individual selections. Expand **Filtering details** on an app to see seven
  local days of domain and address blocks, allowed and blocked requests,
  and TLS connections. The breakdown explains why connections stayed
  encrypted. One connection can carry many requests. Older counts may lack
  reasons, and updates can take about 30 seconds. Viewing counts does not
  start a recording.
- **Filters**: Manage subscribed lists (remote URLs or imported local files),
  edit custom rules (**My rules**), test how active rules treat a URL in a
  chosen app (**Test URL**), and manage trusted sites and user HTTPS
  exclusions.
- **Activity**: Start a live recording, or enable the rolling in-memory
  activity buffer (off by default, cleared immediately when turned off or
  cleared, and never written to disk) to inspect recent requests without
  leaving a recording running. Choose **DNS** to see the queried name, record
  type, transport, time taken and result. A DNS reply can report an error
  and does not prove a subsequent connection succeeded.
  Open a request to see when it was decided and
  what the engine did. **Test current rules** checks the recorded details
  locally without sending the request again. It shows the current match and
  its source when available. Rules may have changed since recording. You can
  allow or block a domain directly. For a narrower rule, choose **Create rule**.
  Choose a domain and its subdomains, or the exact address and path when
  available. Select up to three query parameters to match their values in any
  order. None are selected by default. Some potentially sensitive or long
  values are omitted. Check the rule before saving because custom rules can
  be exported. An app rule follows that package across profiles. Shared UID
  groups require an explicit choice of all filtered apps in this editor.
  **Test draft** checks only this rule against the recording. A successful
  test enables **Save rule**. Other rules can affect the final result.
- **Temporary exception**: From a recorded request, allow one exact host or
  path, or pause HTTPS inspection for that host. Choose 5, 15 or 60 minutes.
  Only the recorded app in that profile is affected, including every member
  of a shared UID. Paths include the scheme, host and port, ignore queries
  and require a readable URL. A host exception excludes subdomains. Pausing
  inspection leaves domain rules in effect. Open the clock in **Activity**
  to review and revoke exceptions, even after clearing the recording. They
  expire in memory and end when filtering stops. Existing connections and
  cached DNS answers may persist until the app reconnects or resolves again.
- **Settings**: Switch between Root and VPN modes, configure HTTPS filtering,
  DNS, and (in VPN mode) Outbound proxy, toggle Stealth tracking switches or
  local userscripts, export or restore configuration backups, and open
  Android's "Always-on VPN" setting.

A **Quick Settings** tile pauses or resumes filtering (and starts the VPN in
VPN mode) after unlocking the device. A resizable **home screen widget** shows
filtering status and today's blocked count, and at its largest the last seven
days. Its switch pauses or resumes filtering (and starts the VPN in VPN mode),
and a button opens **Activity**.

## Filtering capabilities

### Domain, URL, and per-app HTTPS control

- **URL filtering** is on by default and applies request-level rules wherever
  available, for example blocking `news.example/ads/banner` while allowing
  `news.example/articles/today`. Plain HTTP/1 on port 80 needs no certificate.
  For HTTPS over TCP, root mode exposes its local CA only to filtered personal
  apps; VPN mode requires installing the certificate in Settings, and only apps
  that trust user certificates accept it. Until HTTPS inspection is available,
  connections stay encrypted and only domain rules apply. Turn off **URL
  filtering** in **Settings** to filter every app by domain only.
- **Response decompression**: Eligible `gzip`, `deflate`, and `br` responses up
  to 2 MiB are decompressed within bounded time and concurrency limits so
  response rewriting and element hiding apply to compressed pages too.
  Responses carrying `Cache-Control: no-transform` or exceeding a limit pass
  through unchanged with their original encoding.
- **Per-app overrides and user HTTPS exclusions**: Open any filtered app in
  **Apps** to disable HTTPS URL filtering or page element hiding for that app.
  In **Filters › Trusted**, add user HTTPS exclusions (`host` to keep a domain
  encrypted while retaining domain blocking, or `!host` to override a bundled
  exclusion for that host and its subdomains).
- **Path-level exceptions and substitutes**: With URL filtering on, a host
  blocked by a list stays reachable if an exception allows specific paths, so
  the engine inspects individual requests instead of refusing the connection.
  When a rule specifies a bundled substitute for a blocked request, ADBlocker
  serves it locally and counts the request as blocked.
- **QUIC fallback**: ADBlocker refuses QUIC from active filtered apps so they
  fall back to TCP, where standard HTTPS rules apply. Apps that require QUIC
  may fail to connect.

### DNS filtering, encrypted upstream, and CNAME uncloaking

- **Local DNS filtering**: Both modes filter plain DNS queries from active
  filtered apps using the same domain rules and trusted-site exceptions. You
  can choose `0.0.0.0`, `NXDOMAIN`, or `REFUSED` as the block response. Blocked
  answers have a 0-second TTL so Android's shared resolver cache never serves a
  blocked answer to an unselected app.
- **Apps with their own DNS server** in VPN mode can send plain queries
  over UDP or TCP port 53. For queries attributed to a filtered app, the VPN
  checks domain rules and sends allowed queries to the server the app chose.
  This also works when the virtual resolver is unavailable. The encrypted
  upstream setting does not redirect these queries.
- **Encrypted upstream DNS (DoT and DoH)**: In root mode and at the VPN's
  virtual resolver, allowed queries forward to the
  network's resolver by default. In **Settings › DNS**, you can switch to
  DNS-over-TLS (DoT) or DNS-over-HTTPS (DoH) using built-in presets or a custom
  server with bootstrap IPs, verified against Android's system roots.
- **CNAME uncloaking**: Optionally inspects returned CNAME chains and blocks
  responses whose canonical target matches a domain rule, so third-party
  trackers behind first-party subdomains are still blocked.
- **Root Private DNS fallback**: In root mode, you can optionally reject
  outbound TCP port 853 for active apps under the same fail-open quota so
  Android's automatic Private DNS falls back to filtered port-53 lookups.
  Rejection runs only in address families where port-53 capture is active and
  stops immediately if DNS serving stops.

### Page content, Stealth mode, and local userscripts

**Hide page elements** is on by default on decrypted pages. You can turn it off
globally in **Settings** (or with `abd cosmetic off`) or per app.

- **Cosmetic and HTML filtering**: Standard CSS element hiding (`##`),
  procedural filters such as `:has-text()`, AdGuard CSS injection, and
  pre-load HTML element removal (`$$`, compatible uBlock Origin `##^`).
- **Scriptlets and JavaScript rules**: Bundled uBlock Origin and compatible
  AdGuard scriptlets, plus AdGuard JavaScript rules from trusted catalog lists
  and custom rules (disabled on matching pages by `$jsinject`).
- **Request and response rewriting**: `$replace`, `$jsonprune`, `$hls`,
  `$removeheader`, and `$urltransform` (from custom rules and trusted catalog
  lists), plus `$cookie`, `$removeparam`, and `$csp` from any list.
- **App and IP rules**: Per-app targeting with `$app=` (package names, `*`
  prefixes, or `/regex/`), IP/port rules with `$network`, and nested `!#if` /
  `!#else` / `!#endif` conditionals.
- **Stealth mode (opt-in)**: Five independent HTTP privacy switches in
  **Settings › Privacy & extensions**, all off by default: hide third-party
  `Referer`, strip common tracking query parameters, strip `X-Client-Data`,
  send `Sec-GPC: 1`, and block third-party cookies. All five follow `$stealth`
  exceptions.
- **Local userscripts**: Import local `.user.js` scripts in **Settings ›
  Privacy & extensions** and toggle or remove them individually. Matching
  scripts run in page context on decrypted HTML documents with support for
  `none`, `unsafeWindow`, `GM_addStyle`, and `GM_info` (no privileged
  cross-origin `GM_*` bridge). They follow `$extension`, `$document`, and
  `Cache-Control: no-transform`.

See [docs/how-it-works.md](docs/how-it-works.md#filtering) for exact syntax,
matching behavior, and trusted-list rules.

### Filter lists, local rules, and backups

- **Standard and regional lists**: Supports EasyList, uBlock Origin, and
  AdGuard filter lists. During setup, ADBlocker suggests general lists along
  with regional lists matched to your system language, locale region, or
  single-country time zone (for example, EasyList China, AdGuard Chinese,
  AWAvenue Ads Rule, and anti-AD for Chinese locales or mainland China, Hong
  Kong, Macau, and Taiwan).
- **Background updates**: Subscriptions update on a schedule using their
  appropriate upstream builds (Android builds for AdGuard Base, AdGuard
  Chinese, and AdGuard Mobile Ads; uBlock Origin build for AdGuard Tracking
  Protection; AdGuard Base already includes EasyList). Active `!#include`
  directives are followed only within the list's HTTPS origin and directory; if
  a required file fails to download, the previous copy stays active.
- **List status** shows when the running engine has loaded a saved copy.
  If an update fails, open the list to see the error and retry just that
  download. Each remote list can use up to 24 MiB including its expanded
  files. Enabled lists and custom rules share a 64 MiB limit.
- **Local filter list import**: Import `.txt` filter list files from device
  storage (`local://`) alongside remote subscriptions.
- **Configuration backups**: Export settings, app choices, per-app overrides,
  subscribed lists, custom rules, trusted sites, HTTPS exclusions, DNS
  settings, and Stealth switches to JSON and restore them atomically. Secrets
  and runtime data (CA private key, proxy credentials, local userscripts,
  pinned hosts, pauses, statistics, and caches) are never exported.

### Shared UIDs and work profiles (root mode)

- **Shared UIDs**: Apps sharing an Android UID in the same profile share one
  switch, pause state, activity feed, and statistics. Enabling any member
  enables the group, and future members inherit its state.
- **Work profiles**: Work copies of apps appear in **Apps** with a briefcase
  icon and keep independent selections, pauses, activity, and counts. Choices
  persist while a work profile is paused and are cleared if the profile is
  deleted. Domain filtering works out of the box; for HTTPS URL filtering,
  export the public certificate from the work app's HTTPS setup and have the
  profile administrator install it (the app must also trust user certificates
  for the target host). See [work profile trust](SECURITY.md#work-profiles).

## Security and privacy

All filtering, HTTPS verification, DNS resolution, and diagnostics run on your
device. ADBlocker sends no telemetry and does not log visited hosts or
addresses by default.

When **URL filtering** decrypts an HTTPS connection, the app or browser sees
ADBlocker's local certificate instead of the site's original certificate, so
some browser checks (such as Certificate Transparency and built-in pins) no
longer apply. Connections to sensitive sites on the exclusion lists (such as
banks and payment services), sites using Extended Validation (EV) certificates,
and hosts pinned by an app stay encrypted and fall back to domain filtering.

Read [SECURITY.md](SECURITY.md#what-using-it-changes) for the full threat
model and details on [page element hiding](SECURITY.md#hiding-page-elements).
Turn off **URL filtering** in **Settings** at any time to keep all HTTPS
traffic encrypted.

## Limitations

### General

- Plaintext HTTP filtering covers standard HTTP/1 requests on port 80.
- Rules cannot separate ads from legitimate content served from the exact same
  URL.
- Sensitive sites on exclusion lists, sites with EV certificates, and apps
  using certificate pinning stay encrypted and use domain rules only.
- Under **Hide page elements**, procedural rules match elements added
  dynamically after page load, while generic CSS rules based only on a class or
  ID may miss them.

### Root mode

- Plain DNS filtering covers unencrypted DNS lookups from filtered apps.
  Standard DNS-over-HTTPS (`application/dns-message` and `application/dns-json`)
  is also filtered in place when HTTPS inspection decrypts the app's DoH
  connection. Queries sent through Android's strict Private DNS (when a
  provider hostname is configured) or uninspected encrypted DNS bypass DNS
  filtering. Enabling **Block Private DNS fallback (TCP 853)** lets Android's
  automatic Private DNS fall back to filtered DNS, while strict Private DNS
  fails to resolve instead of falling back. Android may also answer from its
  shared resolver cache if another app recently looked up the same domain. With
  URL filtering on, a domain whose HTTPS traffic can be inspected is blocked at
  DNS only if no web exception could apply to it; otherwise individual requests
  are filtered.
- Refuses all UDP traffic to port 443 from active filtered apps, including
  non-QUIC protocols.
- `$network` address rules apply to captured TCP connections on ports 80 and
  443 (including when URL filtering is off).
- Supports the primary user and its managed work profiles, not secondary users.

### VPN mode

- Uses Android's single VPN slot, so starting another VPN stops ADBlocker. To
  forward filtered traffic through a proxy, use **Settings › Outbound proxy**
  (SOCKS5 or HTTP CONNECT).
- Android counts filtered apps' traffic under ADBlocker's data usage.
- Most third-party apps trust only system certificates and therefore receive
  domain filtering rather than URL filtering.
- Filters plain DNS through the virtual resolver, recognized app queries
  to other servers on UDP or TCP port 53, and standard DoH inside decrypted
  HTTPS connections. Strict Private DNS and uninspected encrypted DNS bypass
  this filter.
- Refuses recognized QUIC Initial packets on any UDP port for active filtered
  apps unless exempted by a `$network` address rule.
- `$network` address rules cover both TCP and UDP destinations (including when
  URL filtering is off). For allowed direct TCP addresses, the VPN opens the
  upstream connection before reading the hostname; if a domain rule blocks the
  host, it closes the connection without sending application data.

## FAQ

### Should I install the APK or flash the module in my root manager?

Both filter identically and share the same data in `/data/adb/adblocker`.
Flashing `.apk.zip` also registers ADBlocker in your root manager, where it
only filters while enabled. In either case, you manage apps and lists inside
the ADBlocker app.

### A filtered app stopped working

Open the app in **Apps**, pause filtering for an hour, and try again. If that
resolves the issue, leave filtering off for that app, or disable only HTTPS URL
filtering or page element hiding in its detail screen. To pinpoint a rule,
resume filtering, enable the rolling activity buffer or start a recording in
**Activity**, and repeat the failing action. Open blocked requests to test
the current rules, allow the domain for that app or all apps, or delete a
custom rule from **My rules** (you can also tap **Undo** right after changing a
rule). When reporting a broken app, include its name.

### An app keeps rejecting HTTPS filtering

Apps that enforce certificate pinning reject ADBlocker's local CA and fall back
to domain filtering. Their entry in **Apps** lists affected hosts under
**Domains that reject the certificate**.

In root mode with LSPosed/Vector, enable ADBlocker's hook module for that app
and restart it: ADBlocker retries those hosts on app launch and filters them by
URL afterwards. LSPosed/Vector is only needed for pinned apps, and the app must
remain enabled in **Apps**. Hosts refused less than a minute earlier are not
retried immediately, and an opened connection that the app never uses counts as
a refusal, so a host may need one more restart a minute later. See
[limits of HTTPS inspection](SECURITY.md#limits-of-https-inspection).

### Can I use another VPN or a proxy module alongside ADBlocker?

- **Root mode**: Yes. Android's VPN slot stays free for apps such as Clash
  Meta, and outbound connections keep the original app's UID so per-app VPN or
  proxy rules continue to work. If a specific combination loses connectivity,
  please open an issue with the details.
- **VPN mode**: Android allows only one active VPN at a time, so starting
  another VPN app stops ADBlocker. To forward filtered traffic through a local
  or remote proxy, configure **Settings › Outbound proxy** (SOCKS5 with
  optional UDP relay, or HTTP CONNECT, with optional credentials and CIDR
  bypass rules). Note that if Android's "Block connections without VPN" setting
  is enabled, selected apps lose network access whenever ADBlocker's VPN is
  stopped.

### Battery use

HTTPS inspection decrypts and re-encrypts traffic on the device; domain-only
filtering (globally or per app) avoids this overhead. In VPN mode, packets from
selected apps also pass through ADBlocker's userspace tunnel.

### Where is data stored?

- **Root mode**: `/data/adb/adblocker` (readable only by root).
- **VPN mode**: ADBlocker's private app storage.

<details>
<summary>Root command-line reference</summary>

Run `abd` in a root shell to manage root mode:

- App-managed root mode: `/data/adb/adblocker_direct/bin/abd`
- Root manager module: `/data/adb/modules/adblocker/bin/abd`

The examples below abbreviate this path to `abd`. Most commands accept `--json`
for machine-readable output. Run `abd` with no arguments for the full command
list.

| Command | Description |
| --- | --- |
| `abd status` | Show daemon status and current filtering configuration. |
| `abd scope chosen\|user\|all` | Set the personal filtering scope. |
| `abd app add <package>` | Explicitly select an app. |
| `abd app remove <package>` | Remove an explicit selection. |
| `abd app exclude <package>` | Exclude a personal app from User apps or All apps. Use `abd app include <package>` to restore it. |
| `abd app list` | List apps in scope. Use `--json` for effective filtering levels and availability. |
| `abd app selections --json` | Show the scope, saved selections, and exclusions. |
| `abd app eligibility --json` | List personal app eligibility and members of each named group. |
| `abd app profiles --json` | List work profile serials, eligible packages, and shared UID groups. |
| `abd app https <app> on\|off` | Enable or disable HTTPS URL filtering for one app. |
| `abd app cosmetic <app> on\|off` | Enable or disable page element hiding for one app. |
| `abd ca export` | Print the public CA certificate for a work profile administrator. |
| `abd app pause <package> --minutes <n>` | Pause filtering for one app. Use `abd app resume <package>` to resume early. |
| `abd pause [--minutes <n>]` | Pause filtering for all apps. Use `abd resume` to resume early. |
| `abd url-filtering on\|off` | Enable or disable URL filtering for all filtered apps. |
| `abd cosmetic on\|off` | Enable or disable page element hiding on decrypted pages (on by default). |
| `abd activity-buffer on\|off` | Enable or disable the bounded in-memory activity ring buffer (off by default). |
| `abd temporary --json` | List, grant or revoke a temporary exception in the running engine. Supply one JSON command on stdin. |
| `abd watch clear` | Discard events currently held in the in-memory activity ring buffer. |
| `abd allow add <host>` | Exempt a host and its subdomains from blocking and decryption. Manage with `abd allow remove <host>` and `abd allow list`. |
| `abd https-exclusion add <host>` | Skip HTTPS decryption for a host (prefix with `!` to override a bundled exclusion). Manage with `remove` and `list`. |
| `abd dns [--json]` | Show upstream DNS and DNS blocking configuration. Configure with `abd dns set ...` or reset with `abd dns reset`. |
| `abd stealth [--json]` | Show Stealth tracking protection switches. Configure with `abd stealth set ...` or reset with `abd stealth reset`. |
| `abd userscripts [--json]` | List local `.user.js` userscripts. Manage with `abd userscript import\|enable\|disable\|remove`. |
| `abd lists` | List filter list subscriptions. |
| `abd list add <url>` | Subscribe to a remote list. Manage with `abd list remove\|disable\|enable <url>` or `abd list import <name>`. |
| `abd update` | Download filter lists. |
| `abd rules get` | Print custom rules. Use `abd rules set` to replace them from standard input. |
| `abd rules append [--unique]` | Append rules from standard input. With `--unique`, add a single rule only if absent. |
| `abd rules remove` | Remove exact rule lines supplied on standard input (ignoring surrounding whitespace). |
| `abd rules preview --json` | Test one rule against a recording supplied as JSON on standard input. See [the input example](testdata/protocol/rules-preview-input.json). |
| `abd rules check` | Validate custom rules from standard input and report the class and reason for each unapplied line. |
| `abd pinned` | List hosts whose local certificate an app rejected. Use `abd pinned forget <package> [<host>]` to retry decryption later. |
| `abd backup export` | Print a portable JSON backup of settings, app selections, overrides, lists, rules, DNS, and Stealth settings (never secrets or history). |
| `abd backup import [--json]` | Atomically restore a configuration backup from standard input. |
| `abd reload` | Reload lists, rules, and app selections. |
| `abd stats` | Show filtering statistics. |
| `abd check [--app <package>] [--method <verb>] <url>` | Check a URL against the current rules and show the matching list. The method defaults to GET. Use `--app` to include app-specific rules. |

**Addressing work apps and shared UIDs:**

- For a work app, use `<profile-serial>:<package>` (for example,
  `abd app add 10:com.example.news`). Use the serial from
  `abd app profiles --json`, which may differ from the Android user ID.
- For a shared UID, pass either a member package or the group key (for example,
  `abd app pause 10:@com.example.shared --minutes 15`).

**Configuration files in `/data/adb/adblocker`:**

- `sources`: Subscribed filter list URLs (and imported `local://` entries), one
  per line. Until subscriptions are saved, `sources` does not exist and
  ADBlocker uses the general and matching regional defaults. Any default list
  omitted from `sources` remains enabled; prefix its URL with `#` to disable
  it.
- `exclusion-sources`: Lists of hosts that are never decrypted, one per line.
  Updates add missing bundled exclusion sources to an existing selection; an
  empty selection keeps decryption off.
- `https-exclusions`: User-managed HTTPS exclusions (`host` or `!host`), one
  per line.
- `rules/*.txt`: Custom filter rules. Run `abd update` or `abd reload` after
  manual edits.
- `userscripts/`: Local `.user.js` scripts managed through `abd userscript` or
  the app.

</details>

## How it works

In root mode, ADBlocker resolves the sending app's UID before passing a
connection to the filter and connects upstream using that same app's network
identity. In VPN mode, the same Rust filtering engine runs inside the app over
a userspace TCP/IP stack with optional outbound proxy chaining. See
[docs/how-it-works.md](docs/how-it-works.md) for the full path from kernel
routing and HTTPS verification to the
[adblock-rust](https://github.com/brave/adblock-rust) rule engine.

## Languages

ADBlocker is available in English, Simplified Chinese, Traditional Chinese,
French, German, Indonesian, Japanese, Korean, Brazilian Portuguese, Russian,
Spanish, Turkish, and Vietnamese. It follows the system language, and on
Android 13 or later you can pick a separate language under Android's "App
languages" settings. Translation fixes from native speakers are welcome; see
[docs/translations.md](docs/translations.md) for terminology and verification
checks.

## Contributing

Bug reports and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) for build steps, tests, and conventions, and
follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Copyright (C) 2026 Mercury Li

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License version 3 as published by the Free
Software Foundation. See [LICENSE](LICENSE).

Filter lists and
[AdGuard HTTPS exclusions](https://github.com/AdguardTeam/HttpsExclusions) are
downloaded from their respective maintainers. AdGuard declares the exclusions
project under MIT in its
[`package.json`](https://github.com/AdguardTeam/HttpsExclusions/blob/master/package.json).
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream attributions
and license materials distributed with releases.

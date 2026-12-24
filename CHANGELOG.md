# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 20261224
### Fixed
- Google's internal server addresses (`2002:a…`, in `Received` and `X-Received`) say "private address" where the flag and city would be, and are no longer looked up. They look public, but are 10.x addresses written as IPv6.

## 20261223
### Added
- Headers: `X-Archive-Type` and `X-Archive-Recipient`, added by cPanel's Email Archiving, are explained and grouped under cPanel. It points out when the copy was archived for a different address than the message was sent to.
- The name of the opened file is shown under the subject.
- Headers: more Cisco Secure Email headers are explained and grouped under it (Threat Scanner and AMP verdicts, `X-CSE-*`, `X-Talos-*`, `IronPort-*`), including ones the recipient's own administrators add (`X-…-ESA-…`). Also explained: `X-Forwarded-Encrypted` (Google), `msip_labels`, `Request-ID` and `Client-Request-ID` (Microsoft), `X-Entity-Ref-ID`, `X-Env-Sender` and `X-Bonzo-ID`.
- Headers: `List-Post`, `List-Help`, `List-Archive`, `List-Owner`, `List-Subscribe` and `List-Unsubscribe` say what they're for and list each web page and email address as a link, with any subject the link fills in. A header left by an earlier group is pointed out.
- Headers: `X-IronPort-RemoteIP` and `X-Mailgun-Sending-Ip` show the address's country flag and city.
- IP addresses that can't be located say why: "private address" or "same machine" where the flag and city would be.
- Analytics uses the Google tag snippet Google's console now gives (`gtm.js`), with its settings kept in the tag.
- Map: Google's current markers (`AdvancedMarkerElement`) are used when `GOOGLE_MAPS_MAP_ID` is set. The map's style is in `frontend/src/map-style.json` for the page, and in Google's cloud format in `map-style-cloud.json`, to upload for that map ID.
- "Where to report it": mail from a Google Cloud server goes to Google Cloud's report form, naming the service (Compute Engine) when the server's name shows it.

### Changed
- "Where to report it": Zoho links to its report form instead of an email address.

## 20261222
### Added
- Links: Cisco Secure Email links (`secure-web.cisco.com/…`) show where they really go, including inside another wrapper such as EdgePilot. A link inside several wrappers shows each redirect in turn, not just where it lands.
- Content: images shown inside the message (`cid:` parts) appear in the message preview, and are listed with the attachments so they can be saved or opened in .chimera.
- Links: a link to a page hosted by Microsoft (SharePoint, OneDrive, Forms, Sway, Azure websites and storage) shows Microsoft's phishing and malware report forms for URLs.

### Changed
- "Where to report it": spam from an Outlook account goes to abuse@microsoft.com, since Microsoft's general report page doesn't load in some browsers. A Microsoft-owned network (Azure) links to Microsoft's spam and malware forms for IP addresses.

## 20261218
### Added
- Attachments can be opened in .chimera, the file inspector, straight from the Content tab. The file goes from one browser tab to the other and is never uploaded. Set `CHIMERA_URL` to turn it on; .chimera has to be on the same origin.
- Mail sent through a Google Group or mailing list is explained on the Summary tab: who wrote to the group, each group it went through (from `X-BeenThere`) and when, and who received it. It points out a Reply-To that was added on the way, a recipient who isn't in To or Cc, groups inside groups and long waits. "Where to report it" adds whoever runs the group.
- Headers: `X-BeenThere`, `Mailing-list`, `X-Google-Group-Id` and `X-Spam-Checked-In-Group` are explained, and Reply-To says when it was added on the way.

### Changed
- Domain links open in .tycho, the Domain Inspector's new name, at its new address (`https://mariani.life/tycho/`).

## [20261118]
### Added
- turboSMTP (serversmtp.com) is recognised as a sending service: its headers are grouped on the Headers tab, and "Where to report it" points to abuse@serversmtp.com, quoting the account id, relay id and tracking header.
- Links: turboSMTP click-tracking links (`serversmtpurl.com/tracking-…`) show what their token decodes to (the message id and link id). The destination itself is only on turboSMTP's servers, so it can't be shown.
- Links: redirects that carry their destination in base64 (`?u=aHR0cHM6Ly9…`, as home-made click trackers do) show where they really go.

## [20261112]
### Added
- Links wrapped by Adobe click tracking (`adobe.com/api/mailings/click/…`) show where they really go.
- Links: email (`mailto:`) and phone (`tel:`) links are listed too, with the email's domain highlighted and checkable. A `mailto:` whose text shows a different address than it writes to is flagged.

## [20261103]
### Added
- Links wrapped by Amazon SES click tracking (`awstrack.me`) show where they really go.

## [20261102]
### Added
- Links: the registered domain is highlighted in each URL, so look-alike subdomains and `user@host` tricks stand out, and each link has VirusTotal checks for its domain and full URL.
- Links wrapped by a protection or tracking service (Barracuda Link Protect, Microsoft Safe Links, Proofpoint URL Defense v2/v3, Google redirects and other `?url=`-style redirects, including nested ones) show where they really go. The "text shows a different site" warning and the look-alike check use that real destination.

### Changed
- Outlook `.msg` files are read in full instead of headers only: the plain-text body, the HTML body (taken from Outlook's own copy, or unwrapped from the RTF body it keeps for HTML mail), inline images, attachments and attached Outlook items are rebuilt into a MIME message, so the Content tab, links and attachments work as for `.eml`. Attached items with no internet headers get From, To, Subject and Date from Outlook's own fields.
- DKIM body hashes aren't checked for a body rebuilt from a `.msg` (it can't match what was signed); the Authentication tab says why instead of reporting the body as altered.

## [20261026]
### Added
- "Who sent it": what the From line claims next to what the headers show (logged-in account, envelope sender, DKIM signer, sending-service account ids, the server that handed the message to the recipient's provider), with mismatches flagged.
- "Where to report it": the sending service's abuse contact (with the ids to quote), the network owner's abuse address looked up live from the regional internet registry, the domain's registrar, and APWG. The recipient's own provider is never suggested.
- Authentication summary on the Summary tab and at the top of the Authentication tab, with a plain-English verdict. Each card says what the check proved (which server may send for which domain, who signed it); alignment with From is only shown once a check passed. When the receiver recorded nothing, results from ARC-Authentication-Results are used and labelled as such.
- Live checks on the Authentication tab, one section per technology, each next to what the receiving server recorded:
  - SPF: the sender's record, evaluated for the sending IP (includes, redirects, macros, the 10-lookup limit) with a trace of which term matched.
  - DKIM: each signature verified in the browser against the key published in DNS (RSA and Ed25519), with the key's type and size and a clear explanation when only the body differs.
  - DMARC: the record, its validity and every tag explained, warnings for p=none, missing rua, partial pct and unauthorised external report addresses, and a DMARC verdict from the live results.
  - Reverse DNS: forward-confirmed reverse DNS and HELO name for the sending server; MX records for the sender's domains in their own section.
- Headers tab: one table in message order with a Group column and a group filter; each header's raw text is folded away under its plain-English reading.
- Authentication headers explained one line per part: every Authentication-Results property and comment (header.b, dkim-atps, p=/dis=, key size…), Received-SPF fields, DKIM/ARC/DomainKey tags, SpamAssassin rule lists and reports.
- Recognises Zoho ZeptoMail and Campaigns, Eventbrite, SparkPost's X-MSYS-API metadata, OpenDMARC/OpenDKIM stamps and more Exchange Online headers; "Who sent it" shows the Microsoft 365 organisation (X-OriginatorOrg).
- Disguised text: letters from other alphabets that pass for Latin ones (Cyrillic "Ѕtоrаgе"), styled Unicode letters, invisible characters and punycode (xn--) domains are detected in the From, Reply-To and Sender names and addresses, the envelope sender, the subject and link domains. The Summary says what each one really reads as, and the letters are highlighted in the title (hover for which character each one is).
- Recorded results that don't hold up are flagged: a DKIM pass for a domain with no signature in the message, or a pass in ARC/X-Original headers (written by a server along the way, often the sender's) that fails when checked now. The headline becomes "Unproven", the cards and "Who sent it" use what checks out now, and the recorded claim is shown with a warning. Recorded passes from the receiving server's own headers that fail now are noted more gently (DNS may have changed since).
- Spam-filter rules (X-Spam-Status, X-Spam-Test-Scores, X-Spam-Report, Rspamd, Barracuda) are shown as a Rule / Points / What it means table with a total, a web-search link per rule, and plain-English descriptions for over 260 common SpamAssassin rules. Rules this page doesn't know take the server's own description from X-Spam-Report when there is one.
- A rejected Google Maps key now shows a message instead of a broken map.
- Initial version, built on the Domain Inspector's structure (PHP API + React front-end).
- Paste, drop or open `.eml`, `.msg` (headers only) and plain-text email sources; parsed entirely in the browser.
- Route: each Received header parsed (Exim, Postfix, Sendmail, Exchange, Gmail and others), shown as a flow with the encryption, TLS version, protocol, server software and delay of every link, plus a map of the relays.
- Authentication: SPF, DKIM, DMARC and ARC results, with alignment against the From domain.
- Headers: every header explained and grouped by the service that added it (Amazon SES, Microsoft 365, Google, SendGrid, Mailgun, Proofpoint, SpamAssassin, cPanel…). Decodes SES message-id timestamps and Feedback-ID regions, Exchange anti-spam reports, SpamAssassin/Rspamd verdicts and Outlook Thread-Index.
- Checked against real messages: older Exim TLS notation (`TLSv1:CIPHER:256`), IIS SMTPSVC and its pickup service, filtering gateways that re-inject mail internally, electric.net and X-OriginalArrivalTime headers. Obsolete TLS (1.0/1.1) and logins over unencrypted connections are flagged; unencrypted hops inside a private network are reported separately.
- Content: MIME structure, attachments (downloadable; attached emails can be analysed), links with mismatched text, and a preview that blocks scripts and remote images.

### Fixed
- When no server recorded SPF, DKIM or DMARC results (common behind gateways that don't add Authentication-Results), the summary said "Not checked" even though the live checks passed. Gaps are now filled from the live checks; results a server did record still take priority. Each card lists both sources ("In the email" and "Live check"). "Who sent it" uses the same results.
- The sending server was misidentified when the sender's own Exchange server relayed to itself (exch01 → exch01): the handoff stopped on that private hop, so SPF and reverse DNS weren't checked. Only a loop on the receiving side is now skipped.
- DKIM body hashes failed for files saved with extra blank lines between the headers and the body (several mail apps do this). Those lines are ignored when that makes the hash match, and the verification says so.
- X-Spam-Status rule lists in Amavis' bracketed form (`tests=[AWL, BAYES_50, …]`) kept the brackets on the first and last rule names.
- DKIM results recorded with a bare `header.i=example.com` (Zoho) lost their domain ("Signed by ;").
- DKIM signature details are a Tag / Value / Meaning table like DMARC's, including bh= and b=.
- Route: a server known by an internal name (exch01.ELWOOD.local, 10.0.3.25) but seen by the next server under a public one (hybrid.example.com, 66.244.119.124) is now shown under the public name, with the internal one underneath. The sending server (the last one outside the recipient's provider) is labelled, and the hop count says how many hops were between servers and how many inside one.
- A gateway passing mail through its own content filter ("by localhost", e.g. amavis on port 10024) was mistaken for the sending server, so SPF was checked against the gateway's IP instead of the real sender's. Those loops now count as the same machine, and the route shows them inside the gateway's step.

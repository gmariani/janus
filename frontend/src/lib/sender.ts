import type { NetworkInfo } from '../types';
import { domainOf, parseAddressList } from './address';
import type { Analysis } from './analyze';
import { aligned, organizationalDomain } from './auth';
import type { Tone } from './explain';
import { hostMatches, SERVICES, type ReportField } from './data/services';
import { isAttachment, leafParts } from './mime';
import { formatUtc } from './format';
import { groupMail } from './groups';
import { ipScope } from './ip';
import { findHeader, type HeaderField } from './message';
import type { Hop } from './route';

/** One thing the headers say about who sent the message. */
export interface Identity {
    label: string;
    value: string;
    kind?: 'email' | 'domain' | 'ip';
    tone?: Tone;
    hint?: string;
    /** Smaller lines under the value: the kind of service, ids to quote… */
    details?: { label: string; value: string }[];
}

export interface ReportTarget {
    who: string;
    role: string;
    why: string;
    email: string | null;
    url: string | null;
    /** More report forms, for other kinds of abuse. */
    forms?: { label: string; url: string }[];
    /** Identifiers to quote so they can find the account or server; `block` values (headers, body) are many lines, to copy rather than show. */
    quote: { name: string; value: string; block?: boolean }[];
    /** Where the contact came from: our list of services, or the registry, live. */
    source: 'service' | 'registry' | 'domain' | 'general';
}

export interface SenderReport {
    claimed: Identity[];
    actual: Identity[];
    findings: { text: string; tone: Tone }[];
    /** The server that really handed the message over, by name and address, and why that one. */
    server: { name: string | null; ip: string | null; hint: string } | null;
    /** The hop where the recipient's provider took over; its sender is the last outside server. */
    handoff: Hop | null;
    targets: ReportTarget[];
}

/**
 * Microsoft 365 Enhanced Filtering's record of who really sent it, when the message reached
 * Microsoft through another gateway first: the hand-off hop is then that gateway, not the sender.
 */
/** Microsoft's forms for abuse from an Azure address (Outlook spam goes to abuse@microsoft.com). */
export const AZURE_SPAM_FORM = 'https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Spam';
export const AZURE_MALWARE_FORM = 'https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Malware';

/** Google's form for abuse from Google Cloud servers (Gmail accounts have their own, in services.ts). */
export const GOOGLE_CLOUD_FORM = 'https://support.google.com/code/contact/cloud_platform_report?hl=en';

/** 252.163.108.136.bc.googleusercontent.com: the default name of the Compute Engine server at 136.108.163.252. */
function computeEngineHost(name: string | null | undefined, ip: string): boolean {
    const reversed = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\.bc\.googleusercontent\.com\.?$/i.exec(name ?? '');
    return !!reversed && reversed.slice(1).reverse().join('.') === ip;
}

export function originalSender(analysis: Analysis): { ip: string | null; domain: string | null } | null {
    return analysis.route.originalSender;
}

/** Addresses whose network owner (and abuse desk) is worth looking up. */
export function networkTargets(analysis: Analysis): string[] {
    const handoff = analysis.handoff !== null ? analysis.route.hops[analysis.handoff] : null;
    const ips = [originalSender(analysis)?.ip, handoff?.from?.ip, analysis.route.clientIp?.ip, analysis.route.originIp].filter((ip): ip is string => !!ip && ipScope(ip) === 'public');
    return [...new Set(ips)].slice(0, 4);
}

/** Accounts the sender logged in with, from wherever servers recorded them. */
function loggedInAccounts(analysis: Analysis): Identity[] {
    const out: Identity[] = [];
    const add = (value: string | null | undefined, source: string) => {
        const v = value?.trim().replace(/^\[|\]$/g, '');
        if (v && v !== 'yes' && !out.some((i) => i.value.toLowerCase() === v.toLowerCase())) {
            out.push({ label: 'Account', value: v, kind: v.includes('@') ? 'email' : undefined, tone: 'info', hint: `The account that logged in to send it (from ${source}).` });
        }
    };
    for (const hop of analysis.route.hops) add(hop.authenticated, `Received (hop ${hop.number})`);
    const h = (key: string) => findHeader(analysis.message.headers, key);
    add(/authenticated_id:\s*(\S+)/i.exec(h('x-get-message-sender-via')?.value ?? '')?.[1], 'X-Get-Message-Sender-Via');
    add(h('x-authenticated-sender')?.value.split(/:\s*/).pop(), 'X-Authenticated-Sender');
    add(h('x-authenticated_id')?.value, 'X-Authenticated_ID');
    add(h('x-originating-email')?.value, 'X-Originating-Email');
    for (const result of analysis.auth.results) for (const r of result.results) add(r.props['smtp.auth'], 'Authentication-Results');
    return out;
}

/**
 * A service's account and campaign ids, labeled as on the Headers tab (Job id, Campaign id…).
 * Identifiers are the monospace facts; opaque headers fall back to their name.
 */
function accountIds(analysis: Analysis, keys: string[]): { label: string; value: string }[] {
    return keys.flatMap((key) => {
        if (key === 'message-id') return [];
        const explained = analysis.headers.find((x) => x.field.key === key);
        if (!explained?.field.value.trim()) return [];
        const ids = explained.facts.filter((f) => f.mono && f.tone !== 'muted');
        return ids.length ? ids.map((f) => ({ label: f.label, value: f.value })) : [{ label: explained.field.name, value: explained.field.value.trim() }];
    });
}

/** One part of the message, ready to paste into a report form's box; nothing when the message lacks it. */
function formField(analysis: Analysis, field: ReportField): ReportTarget['quote'] {
    switch (field) {
        case 'from':
            return analysis.from ? [{ name: 'From', value: analysis.from.address }] : [];
        case 'subject':
            return analysis.subject?.trim() ? [{ name: 'Subject', value: analysis.subject.trim() }] : [];
        case 'headers':
            return [{ name: 'Headers', value: analysis.message.headers.map((f) => f.raw).join('\n'), block: true }];
        case 'body': {
            const body = bodyText(analysis);
            return body ? [{ name: 'Body', value: body, block: true }] : [];
        }
    }
}

/** The message text as a reader sees it: the plain-text part, else the HTML part without its markup. */
function bodyText(analysis: Analysis): string | null {
    if (!analysis.mime) return null;
    const parts = leafParts(analysis.mime).filter((p) => p.text !== null && !isAttachment(p));
    const plain = parts.find((p) => p.type === 'text/plain')?.text;
    if (plain?.trim()) return plain.trim();
    const html = parts.find((p) => p.type === 'text/html')?.text;
    if (!html?.trim()) return null;
    const text = html
        .replace(/<(style|script|head)\b[\s\S]*?<\/\1>/gi, '')
        .replace(/<br\s*\/?>|<\/(p|div|tr|li|h[1-6])>/gi, '\n')
        .replace(/<[^>]+>/g, '')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;|&apos;/gi, "'")
        .replace(/&amp;/gi, '&')
        .replace(/[ \t]+\n/g, '\n')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
    return text || null;
}

export function senderReport(analysis: Analysis, networks: Record<string, NetworkInfo | null> | null): SenderReport {
    const { auth, route, message } = analysis;
    const headers = message.headers;
    const h = (key: string): HeaderField | undefined => findHeader(headers, key);
    const from = analysis.from;
    const fromDomain = from?.domain ?? null;
    const handoff = analysis.handoff !== null ? route.hops[analysis.handoff] : null;

    // ------------------------------------------------------------- Claimed
    const claimed: Identity[] = [];
    if (from) {
        if (from.name) claimed.push({ label: 'Display name', value: from.name });
        claimed.push({ label: 'From address', value: from.address, kind: 'email' });
    }
    const sender = parseAddressList(h('sender')?.decoded ?? '')[0];
    if (sender && sender.address.toLowerCase() !== from?.address.toLowerCase()) claimed.push({ label: 'On behalf of', value: sender.address, kind: 'email' });
    const replyTo = parseAddressList(h('reply-to')?.decoded ?? '')[0];
    if (replyTo && replyTo.address.toLowerCase() !== from?.address.toLowerCase()) claimed.push({ label: 'Replies go to', value: replyTo.address, kind: 'email' });

    // -------------------------------------------------------------- Actual
    // Plain answers only: is the From genuine, which account, which service or server. The detail tabs have the rest.
    const actual: Identity[] = [];
    const envelope = h('return-path')?.value.replace(/^<|>$/g, '').trim() || route.hops.find((hop) => hop.envelopeFrom)?.envelopeFrom || null;
    if (fromDomain) {
        const verified = auth.dmarc.verdict === 'pass' || auth.spf.aligned || auth.dkimVerdict.aligned;
        actual.push(
            verified
                ? { label: 'Genuine?', value: `Yes: ${fromDomain} sent or approved it`, tone: 'good', hint: 'It passed the checks that tie a message to its From domain (DMARC, SPF, DKIM): see the Authentication tab. A hacked account at that domain would still pass.' }
                : auth.dmarc.verdict === 'fail'
                  ? { label: 'Genuine?', value: `No: it failed ${fromDomain}'s own check`, tone: 'bad', hint: 'The domain publishes a DMARC policy and this message failed it: see the Authentication tab.' }
                  : { label: 'Genuine?', value: `Unproven: nothing ties it to ${fromDomain}`, tone: 'warn', hint: "It isn't signed by, or sent from a server approved by, the From domain: anyone could have written that address. See the Authentication tab." },
        );
    }

    const accounts = loggedInAccounts(analysis);
    actual.push(...accounts);
    if (!accounts.length && route.hops.some((hop) => hop.authenticated === 'yes')) {
        actual.push({ label: 'Account', value: "Logged in, but the name wasn't recorded", tone: 'muted' });
    }

    const sending = analysis.services.filter((s) => s.side === 'sending');
    for (const detected of sending) {
        const s = detected.service;
        actual.push({ label: 'Sent through', value: s.name, details: [{ label: 'Kind', value: s.kind }, ...accountIds(analysis, s.account ?? [])].slice(0, 4) });
    }
    const tenant = h('x-originatororg')?.value.trim();
    if (tenant) actual.push({ label: 'Microsoft 365 organization', value: tenant, kind: 'domain', hint: 'The Microsoft 365 customer (tenant) whose account sent it.' });

    // No known service: the server and whoever owns its network is what to block or report.
    const original = originalSender(analysis);
    if (!sending.length && original) {
        const net = original.ip ? networks?.[original.ip] : null;
        actual.push({
            label: 'Sending server',
            value: [original.domain, original.ip ? `[${original.ip}]` : ''].filter(Boolean).join(' '),
            tone: 'info',
            hint: 'The message passed through another gateway before Microsoft 365; Microsoft recorded the server that really sent it (Enhanced Filtering).',
            details: net?.organization || net?.name ? [{ label: 'Network owner', value: (net.organization ?? net.name) as string }] : [],
        });
    } else if (!sending.length && handoff?.from) {
        const name = handoff.from.rdns ?? handoff.from.name;
        const net = handoff.from.ip ? networks?.[handoff.from.ip] : null;
        actual.push({
            label: 'Sending server',
            value: [name, handoff.from.ip && handoff.from.ip !== name ? `[${handoff.from.ip}]` : ''].filter(Boolean).join(' '),
            tone: 'info',
            hint: "The last server before the recipient's provider took over, as recorded by that provider: the part of the route that can't be made up.",
            details: net?.organization || net?.name ? [{ label: 'Network owner', value: (net.organization ?? net.name) as string }] : [],
        });
    }

    // The server itself, whether or not a known service ran it.
    const server: SenderReport['server'] = original
        ? { name: original.domain, ip: original.ip, hint: 'The message passed through another gateway before Microsoft 365; Microsoft recorded the server that really sent it (Enhanced Filtering).' }
        : handoff?.from
          ? {
                name: handoff.from.rdns ?? handoff.from.name,
                ip: handoff.from.ip,
                hint: "The last server before the recipient's provider took over, as recorded by that provider: the part of the route that can't be made up.",
            }
          : null;

    // ------------------------------------------------------------ Findings
    const findings: SenderReport['findings'] = [];
    for (const account of accounts) {
        const domain = domainOf(account.value);
        if (domain && fromDomain && !aligned(domain, fromDomain)) {
            findings.push({ tone: 'bad', text: `Sent by the account ${account.value}, but the From address claims ${from?.address}.` });
        } else if (domain && fromDomain) {
            findings.push({ tone: 'good', text: `The account that logged in (${account.value}) matches the From domain.` });
        }
    }
    if (from?.name && /@/.test(from.name)) {
        const shown = domainOf(from.name) ?? from.name;
        if (fromDomain && !from.name.toLowerCase().includes(from.address.toLowerCase())) {
            findings.push({ tone: 'bad', text: `The display name shows "${from.name}", but the real address is ${from.address} (${shown} vs ${fromDomain}).` });
        }
    }
    if (replyTo?.domain && fromDomain && !aligned(replyTo.domain, fromDomain)) {
        findings.push({ tone: 'warn', text: `Replies go to ${replyTo.domain}, not ${fromDomain}. Common for help desks and newsletters; a classic trick in phishing.` });
    }

    // ------------------------------------------------------------- Targets
    const targets: ReportTarget[] = [];
    const messageId = h('message-id')?.value.trim();
    const viaGroup = groupMail(analysis);

    for (const detected of analysis.services) {
        const s = detected.service;
        if (detected.side !== 'sending' || s.kind === 'Security gateway' || s.kind === 'Spam filter' || s.kind === 'Hosting control panel') continue;
        let quote: ReportTarget['quote'];
        if (s.abuse?.asks) {
            // A form with its own boxes: give them exactly what it asks for.
            quote = s.abuse.asks.flatMap((field) => formField(analysis, field));
        } else {
            quote = (s.account ?? []).map((key) => h(key)).filter((f): f is HeaderField => !!f?.value.trim()).map((f) => ({ name: f.name, value: f.value.trim() }));
            if (messageId && !quote.some((q) => q.name.toLowerCase() === 'message-id')) quote.push({ name: 'Message-ID', value: messageId });
        }
        targets.push({
            who: s.name,
            role: s.kind,
            why:
                // Google ran the group; the account that wrote to it is elsewhere, unless it's Google's too.
                viaGroup?.google && s.name.startsWith('Google') && !hostMatches(domainOf(viaGroup.author), s.dkim)
                    ? `The message was sent to you by a Google Group, ${viaGroup.steps.at(-1)?.address}. Google can look into the group and suspend it.`
                    : s.kind === 'Mailbox provider'
                    ? `The message was sent from a ${s.name} account. ${s.name} can suspend that account.`
                    : `The message was sent through ${s.name}. They can suspend the customer account that sent it.`,
            email: s.abuse?.email ?? null,
            url: s.abuse?.url ?? null,
            quote,
            source: 'service',
        });
    }

    // Abuse desks match reports against their logs by address and time.
    const timeAt = (ip: string) => {
        const hop = route.hops.find((x) => x.from?.ip === ip && x.date);
        return hop?.date ? formatUtc(hop.date.time) : null;
    };
    const addNetwork = (ip: string | null | undefined, role: string, why: string) => {
        if (!ip || ipScope(ip) !== 'public') return;
        const net = networks?.[ip];
        const host = route.hops.flatMap((x) => (x.from?.ip === ip ? [x.from.rdns, x.from.name] : [])).find((name) => computeEngineHost(name, ip));
        // Google Cloud: by the server's name, or the abuse address Google registers for its cloud networks.
        if (host || net?.abuseEmail?.toLowerCase() === 'google-cloud-compliance@google.com') {
            if (targets.some((t) => t.url === GOOGLE_CLOUD_FORM && t.quote.some((q) => q.value === ip))) return;
            targets.push({
                who: 'Google Cloud',
                role,
                why: `${why} ${host ? 'The server name is the one Google gives Compute Engine servers, so choose Compute Engine as the service in the form.' : "The form asks which service it came from: choose Not Sure if you can't tell."} Send one report per IP address.`,
                email: null,
                url: GOOGLE_CLOUD_FORM,
                quote: [
                    ...(host ? [{ name: 'Service', value: 'Compute Engine' }] : []),
                    { name: 'IP address', value: ip },
                    ...(host ? [{ name: 'Server name', value: host }] : []),
                    ...(timeAt(ip) ? [{ name: 'Time (UTC)', value: timeAt(ip) as string }] : []),
                    ...formField(analysis, 'headers'),
                ],
                source: 'service',
            });
            return;
        }
        if (!net) return;
        const who = net.organization ?? net.name ?? ip;
        const microsoft = /\bmicrosoft\b/i.test(`${net.organization ?? ''} ${net.name ?? ''}`);
        // Outlook's own servers: the Outlook account is the one to report, already listed.
        const outlook = microsoft ? targets.find((t) => t.who.startsWith('Microsoft') && t.source === 'service') : undefined;
        if (outlook) {
            outlook.why += ` (Microsoft also owns the network of ${ip}.)`;
            return;
        }
        const existing = targets.find((t) => t.email && net.abuseEmail && t.email.toLowerCase() === net.abuseEmail.toLowerCase());
        if (existing) {
            existing.why += ` (Also the registered abuse contact for ${ip}.)`;
            return;
        }
        if (targets.some((t) => t.source === 'registry' && t.who === who && t.email === net.abuseEmail)) return;
        targets.push({
            who,
            role,
            why: microsoft ? `${why} Microsoft takes reports about Azure servers through its forms.` : why,
            email: net.abuseEmail,
            url: microsoft ? AZURE_SPAM_FORM : null,
            forms: microsoft ? [{ label: 'Malware report form', url: AZURE_MALWARE_FORM }] : undefined,
            quote: [{ name: 'IP address', value: ip }, ...(timeAt(ip) ? [{ name: 'Time (UTC)', value: timeAt(ip) as string }] : []), ...(net.name ? [{ name: 'Network', value: `${net.name}${net.handle ? ` (${net.handle})` : ''}` }] : [])],
            source: 'registry',
        });
    };
    const handoffName = handoff?.from?.rdns ?? handoff?.from?.name;
    // Behind a gateway, the hand-off is the gateway: report the original sender's network instead.
    if (original?.ip) addNetwork(original.ip, 'Network owner', `Owns the network of ${original.domain ?? original.ip}, the server that really sent the message (recorded by Microsoft 365 before its gateway). If that's a cloud or hosting server, they can shut it down.`);
    else addNetwork(
        handoff?.from?.ip,
        'Network owner',
        `Owns the network of ${handoffName ?? 'the server'} that handed the message to your provider. If that's a cloud or hosting server (EC2, a VPS, a shared host), they can shut it down.`,
    );
    addNetwork(route.clientIp?.ip, "Sender's internet provider", "The sender's own connection, from the header their mail service added.");
    if (route.originIp !== handoff?.from?.ip) addNetwork(route.originIp, 'Earliest network on record', 'Where the first recorded server says the message came from. Less certain: this part of the headers could be forged.');

    // Through a group: its admins can see who made it, who's in it and where its replies go.
    const group = viaGroup?.steps.at(-1)?.address;
    const groupDomain = group ? organizationalDomain(domainOf(group) ?? '') : null;
    if (group && groupDomain && groupDomain !== 'googlegroups.com') {
        targets.push({
            who: `Whoever runs ${groupDomain}`,
            role: 'Group owner',
            why: `The group ${group} sent it to you. Their email admin can check who created the group, who added you and where its replies go; if they don't know the group, someone else may have access to their account. Call, or use their website: mail to an address there could go to the same group.`,
            email: null,
            url: null,
            quote: [{ name: 'Group', value: group }, ...(h('x-google-group-id') ? [{ name: 'X-Google-Group-Id', value: h('x-google-group-id')!.value.trim() }] : []), ...(messageId ? [{ name: 'Message-ID', value: messageId }] : [])],
            source: 'domain',
        });
    }

    // A service's own domain (gmail.com, amazonses.com) isn't worth a registrar report.
    const servicesOwn = (domain: string) => SERVICES.some((s) => hostMatches(domain, s.dkim) || hostMatches(domain, s.hosts));
    const domains = [...new Set([auth.dmarc.verdict === 'pass' ? fromDomain : null, envelope ? domainOf(envelope) : null].filter((d): d is string => !!d).map(organizationalDomain))].filter(
        (d) => !servicesOwn(d),
    );
    for (const domain of domains) {
        targets.push({
            who: `The registrar of ${domain}`,
            role: 'Domain registrar',
            why: `If ${domain} itself was registered to send spam or phishing, its registrar can suspend the domain. Look up the registrar's abuse contact.`,
            email: null,
            url: `https://lookup.icann.org/en/lookup?name=${encodeURIComponent(domain)}`,
            quote: [{ name: 'Domain', value: domain }],
            source: 'domain',
        });
    }

    targets.push({
        who: 'Anti-Phishing Working Group',
        role: 'Phishing only',
        why: 'If this is phishing, forward it (as an attachment) to APWG; their feeds reach browsers and mail providers. Also mark it as spam or phishing in your mail app so your own provider learns from it.',
        email: 'reportphishing@apwg.org',
        url: 'https://apwg.org/reportphishing/',
        quote: [],
        source: 'general',
    });

    return { claimed, actual, findings, server, handoff, targets };
}

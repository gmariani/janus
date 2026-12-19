import { domainOf, parseAddressList } from './address';
import type { Analysis } from './analyze';
import { organizationalDomain, parseArc } from './auth';
import type { ParsedDate } from './date';
import type { Tone } from './explain/types';
import { secondsToTime } from './format';
import { findHeader, findHeaders, type HeaderField } from './message';
import { parseReceived } from './received';

/** One group (or mailing list) the message went through. */
export interface GroupStep {
    address: string;
    /** When it came in and when it was passed on; null when the headers don't say (only Google's do). */
    receivedAt: ParsedDate | null;
    passedOnAt: ParsedDate | null;
}

/** Mail that came through a group: the sender wrote to the group, and the group sent it to its members. */
export interface GroupMail {
    /** Google Groups, rather than other list software (Mailman…). */
    google: boolean;
    /** Who wrote to the group: the address before the group rewrote From, when it did. */
    author: string | null;
    /** In the order the message went through them. */
    steps: GroupStep[];
    /** The mailbox it was delivered to. */
    deliveredTo: string | null;
    findings: { text: string; tone: Tone }[];
}

/** Longer than this in a group is worth pointing out: they normally pass mail on in seconds. */
const LONG_HOLD = 120;

/** X-BeenThere: the group's address, then (Google) a check value of its own. */
export function beenThere(field: HeaderField): string | null {
    return parseAddressList(field.value.split(';')[0])[0]?.address || null;
}

/** The groups the message went through, first to last. Each adds its header on top, so the last is first. */
export function groupAddresses(headers: HeaderField[]): string[] {
    const seen = findHeaders(headers, 'x-beenthere').map(beenThere).reverse();
    // Without one, Google's "Mailing-list: list team@example.com; contact …" still names the last group.
    if (!seen.length && findHeader(headers, 'x-google-group-id')) seen.push(/^list\s+([^\s;]+@[^\s;]+)/i.exec(findHeader(headers, 'mailing-list')?.value ?? '')?.[1] ?? null);
    const unique = new Map(seen.filter((a): a is string => !!a).map((a) => [a.toLowerCase(), a]));
    return [...unique.values()];
}

/**
 * Whether Reply-To was put in on the way: one server signed the message twice (ARC), and only the later signature covers
 * a Reply-To. Only signatures by the same domain are compared, as each signer has its own list of headers it covers.
 */
export function replyToAdded(headers: HeaderField[]): boolean {
    if (!findHeader(headers, 'reply-to')) return false;
    const signatures = parseArc(headers).flatMap((set) => (set.signature?.domain ? [set.signature] : []));
    return signatures.some((early, i) => !early.signedHeaders.includes('reply-to') && signatures.slice(i + 1).some((late) => late.domain === early.domain && late.signedHeaders.includes('reply-to')));
}

/** Where the message went through groups, and what doesn't look right about it; null when it didn't. */
export function groupMail({ message: { headers }, from, to }: Pick<Analysis, 'message' | 'from' | 'to'>): GroupMail | null {
    const addresses = groupAddresses(headers);
    if (!addresses.length) return null;
    const value = (key: string) => findHeader(headers, key)?.value.trim();

    const google = !!value('x-google-group-id') || headers.some((h) => h.key.startsWith('list-') && /groups\.google\.com|googlegroups\.com/i.test(h.value));
    const author = parseAddressList(value('x-original-sender') ?? '')[0]?.address ?? from?.address ?? null;
    const deliveredTo = parseAddressList(value('delivered-to') ?? value('x-original-to') ?? value('envelope-to') ?? '')[0]?.address ?? null;

    // Google writes X-BeenThere between its own Received lines: the one under it is the group getting the message, the one over it the group passing it on.
    const timeNear = (index: number, step: 1 | -1): ParsedDate | null => {
        for (let i = index + step; i >= 0 && i < headers.length; i += step) {
            if (/^(x-)?received$/.test(headers[i].key)) return parseReceived(headers[i].value).date;
        }
        return null;
    };
    const steps = addresses.map((address): GroupStep => {
        const index = google ? headers.findIndex((h) => h.key === 'x-beenthere' && beenThere(h)?.toLowerCase() === address.toLowerCase()) : -1;
        return { address, receivedAt: index < 0 ? null : timeNear(index, 1), passedOnAt: index < 0 ? null : timeNear(index, -1) };
    });

    // ------------------------------------------------------------ Findings
    const findings: GroupMail['findings'] = [];
    const last = addresses[addresses.length - 1];
    const groupDomains = new Set(addresses.map((a) => organizationalDomain(domainOf(a) ?? a)));

    const replyTo = parseAddressList(findHeader(headers, 'reply-to')?.decoded ?? '')[0];
    const replyDomain = replyTo?.domain ? organizationalDomain(replyTo.domain) : null;
    const expected = [author, from?.address, ...addresses].some((a) => a?.toLowerCase() === replyTo?.address.toLowerCase());
    if (replyTo && replyDomain && !expected && !groupDomains.has(replyDomain)) {
        findings.push(
            replyToAdded(headers)
                ? {
                      tone: 'bad',
                      text: `Replies go to ${replyTo.address}, which is neither the sender nor the group. That address wasn't on the message when it first arrived: it was added on the way, most likely by the group's settings. Whoever set that up gets your reply.`,
                  }
                : { tone: 'warn', text: `Replies go to ${replyTo.address}, which is neither the sender nor the group.` },
        );
    }
    if (deliveredTo && ![...to, ...parseAddressList(findHeader(headers, 'cc')?.decoded ?? '')].some((m) => m.address.toLowerCase() === deliveredTo.toLowerCase())) {
        findings.push({ tone: 'warn', text: `${deliveredTo} isn't in To or Cc: the message came because of ${last}'s member list. If you never joined that group, someone added you, and replying or unsubscribing tells them the address is in use.` });
    }
    if (steps.length > 1) {
        findings.push({ tone: 'warn', text: `It went through ${steps.length} groups, one a member of the other. To shows only the first, so the group that sent it to you (${last}) is easy to miss.` });
    }
    for (const { address, receivedAt, passedOnAt } of steps) {
        const held = receivedAt && passedOnAt ? (passedOnAt.time - receivedAt.time) / 1000 : 0;
        if (held >= LONG_HOLD) findings.push({ tone: 'info', text: `${address} held it for ${secondsToTime(held)}. Groups normally take seconds; a wait can mean someone had to approve it, or that the group was busy.` });
    }
    const groupDomain = domainOf(last);
    if (groupDomain) {
        findings.push({ tone: 'info', text: `Passing the checks for ${[...new Set([domainOf(author), groupDomain].filter(Boolean))].join(' and ')} shows which account wrote it and which group sent it on, not that either is honest.` });
    }

    return { google, author, steps, deliveredTo, findings };
}

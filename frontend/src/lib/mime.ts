import { decodeBase64, decodeBytes, decodeEncodedWords, decodeQuotedPrintable, decodeRfc2231 } from './encoding';
import { findHeader, splitMessage, splitTopLevel, stripComments, type HeaderField } from './message';

export interface ContentType {
    type: string;
    params: Record<string, string>;
}

/** 'text/plain; charset="utf-8"; format=flowed' => { type: "text/plain", params: { charset: "utf-8", format: "flowed" } } */
export function parseContentType(value: string | null | undefined, fallback = 'text/plain'): ContentType {
    if (!value) return { type: fallback, params: {} };
    const [type, ...rest] = splitTopLevel(stripComments(value).text, ';');
    return { type: type.trim().toLowerCase() || fallback, params: parseParams(rest) };
}

/** Parameters, including RFC 2231 continuations and charsets: filename*0*=utf-8''a%20b; filename*1=c */
export function parseParams(parts: string[]): Record<string, string> {
    const simple: Record<string, string> = {};
    const continued: Record<string, { index: number; value: string; encoded: boolean }[]> = {};
    for (const part of parts) {
        const eq = part.indexOf('=');
        if (eq < 0) continue;
        const rawKey = part.slice(0, eq).trim().toLowerCase();
        let value = part.slice(eq + 1).trim();
        if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) value = value.slice(1, -1).replace(/\\(.)/g, '$1');
        const m = /^([^*]+)\*(?:(\d+)\*?)?$/.exec(rawKey);
        if (m && (m[2] !== undefined || rawKey.endsWith('*'))) {
            (continued[m[1]] ??= []).push({ index: m[2] === undefined ? 0 : parseInt(m[2], 10), value, encoded: rawKey.endsWith('*') });
        } else {
            simple[rawKey] = decodeEncodedWords(value);
        }
    }
    for (const [key, pieces] of Object.entries(continued)) {
        pieces.sort((a, b) => a.index - b.index);
        const first = pieces[0];
        if (first.encoded) {
            // Only the first piece carries charset'lang'; percent-decode the whole value with it.
            const charset = /^([^']*)'[^']*'/.exec(first.value);
            const joined = pieces.map((p, i) => (i === 0 && charset ? p.value.slice(charset[0].length) : p.value)).join('');
            simple[key] = decodeRfc2231(`${charset?.[1] ?? 'utf-8'}''${joined}`);
        } else {
            simple[key] = pieces.map((p) => p.value).join('');
        }
    }
    return simple;
}

export interface MimePart {
    /** "1", "1.2", … like IMAP part numbers; "" for the message itself. */
    path: string;
    type: string;
    params: Record<string, string>;
    headers: HeaderField[];
    disposition: string | null;
    filename: string | null;
    encoding: string;
    contentId: string | null;
    /** Size after transfer decoding, in bytes. */
    size: number;
    children: MimePart[];
    /** Decoded text for text/* parts (capped), null otherwise. */
    text: string | null;
    /** For message/rfc822 attachments: the attached email's own source. */
    message: string | null;
    /** The raw (still encoded) body, for downloading attachments. */
    body: string;
}

const MAX_DEPTH = 12;
const MAX_TEXT = 512 * 1024;

export function parseMime(headers: HeaderField[], body: string, path = '', depth = 0, repair = false): MimePart {
    const contentType = parseContentType(findHeader(headers, 'content-type')?.value);
    const disposition = findHeader(headers, 'content-disposition');
    const dispositionType = disposition ? parseContentType(disposition.value, 'attachment') : null;
    const encoding = (findHeader(headers, 'content-transfer-encoding')?.value ?? '7bit').trim().toLowerCase();
    const filename = dispositionType?.params.filename ?? contentType.params.name ?? null;

    const part: MimePart = {
        path,
        type: contentType.type,
        params: contentType.params,
        headers,
        disposition: dispositionType?.type ?? null,
        filename,
        encoding,
        contentId: findHeader(headers, 'content-id')?.value.replace(/^<|>$/g, '') ?? null,
        size: 0,
        children: [],
        text: null,
        message: null,
        body,
    };

    if (contentType.type.startsWith('multipart/') && contentType.params.boundary && depth < MAX_DEPTH) {
        part.children = splitMultipart(body, contentType.params.boundary).map((chunk, i) => {
            const inner = splitMessage(chunk, { strict: false, repair });
            return parseMime(inner.headers, inner.hasBody || inner.headers.length ? inner.body : chunk, path ? `${path}.${i + 1}` : `${i + 1}`, depth + 1, repair);
        });
        part.size = part.children.reduce((sum, c) => sum + c.size, 0);
        return part;
    }

    const bytes = decodeTransfer(body, encoding);
    part.size = bytes.length;
    if (contentType.type === 'message/rfc822' || contentType.type === 'message/global') {
        part.message = decodeBytes(bytes, 'utf-8');
    } else if (contentType.type.startsWith('text/') && part.disposition !== 'attachment') {
        part.text = decodeBytes(bytes.length > MAX_TEXT ? bytes.slice(0, MAX_TEXT) : bytes, contentType.params.charset);
    }
    return part;
}

export function decodeTransfer(body: string, encoding: string): Uint8Array {
    if (encoding === 'base64') return decodeBase64(body);
    if (encoding === 'quoted-printable') return decodeQuotedPrintable(body);
    return new TextEncoder().encode(body.replace(/\n$/, ''));
}

function splitMultipart(body: string, boundary: string): string[] {
    const lines = body.split('\n');
    const delimiter = `--${boundary}`;
    const parts: string[] = [];
    let current: string[] | null = null;
    for (const line of lines) {
        const trimmed = line.trimEnd();
        if (trimmed === delimiter || trimmed === `${delimiter}--`) {
            if (current) parts.push(current.join('\n'));
            current = trimmed.endsWith('--') && trimmed !== delimiter ? null : [];
            if (current === null) break;
            continue;
        }
        current?.push(line);
    }
    // A message cut off before its closing boundary still has a last part.
    if (current && current.length) parts.push(current.join('\n'));
    return parts;
}

/** Every leaf part, depth first. */
export function leafParts(part: MimePart): MimePart[] {
    return part.children.length ? part.children.flatMap(leafParts) : [part];
}

export function isAttachment(part: MimePart): boolean {
    return part.disposition === 'attachment' || (!!part.filename && part.disposition !== 'inline') || part.message !== null || (!part.type.startsWith('text/') && !part.type.startsWith('multipart/') && part.disposition !== 'inline' && !part.contentId);
}

/** Files in the message: attachments, plus the images and other files shown inside the HTML (cid:). */
export function isFile(part: MimePart): boolean {
    return isAttachment(part) || (!part.children.length && !part.type.startsWith('text/') && !part.type.startsWith('multipart/'));
}

/** A file shown inside the HTML rather than attached. */
export function isInline(part: MimePart): boolean {
    return isFile(part) && !isAttachment(part);
}

/**
 * The HTML with its cid: images (parts it refers to by Content-ID) as data: URLs,
 * so a preview that blocks every remote load can still show them.
 */
export function embedInlineImages(html: string, parts: MimePart[]): string {
    const byId = new Map(parts.filter((p) => p.contentId && p.type.startsWith('image/')).map((p) => [p.contentId!.toLowerCase(), p]));
    if (!byId.size) return html;
    return html.replace(/cid:([^"'\s)>]+)/gi, (match, id: string) => {
        let key = id;
        try {
            key = decodeURIComponent(id);
        } catch {
            // keep it as written
        }
        const part = byId.get(key.toLowerCase());
        if (!part) return match;
        // SVG can carry scripts; the preview's policy blocks them, but don't hand it one anyway.
        if (part.type === 'image/svg+xml') return match;
        const base64 = part.encoding === 'base64' ? part.body.replace(/\s+/g, '') : bytesToBase64(decodeTransfer(part.body, part.encoding));
        return `data:${part.type};base64,${base64}`;
    });
}

function bytesToBase64(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(binary);
}

// ---------------------------------------------------------------- Links

export interface FoundLink {
    url: string;
    host: string | null;
    /** The link's visible text, for HTML links. */
    text: string | null;
    /** Where a known redirector (Barracuda, Safe Links, Proofpoint, Google…) sends the click, when the URL is one. */
    target: string | null;
    /** Every step when wrappers are nested (EdgePilot → Cisco → the page), ending with target. */
    chain: { url: string; host: string | null }[];
    targetHost: string | null;
    /** The visible text names a different site (or, for mailto:, a different address) than the link goes to. */
    mismatch: boolean;
    /** A click-tracking link whose destination is kept on the tracker's servers: what its token decodes to. */
    decoded: DecodedTracking | null;
}

export interface DecodedTracking {
    service: string;
    /** The decoded token, as the tracker wrote it. */
    text: string;
}

/** Web, mailto: and tel: links; other schemes (javascript:, cid:, #anchors…) aren't places a click takes you. */
const LINK_SCHEME = /^(https?:\/\/|mailto:|tel:)/i;

/** Links in the HTML and plain-text parts, deduplicated. Visible text that names another domain is flagged. */
export function findLinks(root: MimePart): FoundLink[] {
    const links = new Map<string, FoundLink>();
    for (const part of leafParts(root)) {
        if (part.text === null) continue;
        if (part.type === 'text/html') {
            const doc = new DOMParser().parseFromString(part.text, 'text/html');
            for (const a of doc.querySelectorAll('a[href]')) {
                const url = a.getAttribute('href')?.trim() ?? '';
                if (!LINK_SCHEME.test(url)) continue;
                const text = (a.textContent ?? '').replace(/\s+/g, ' ').trim() || null;
                const host = hostOf(url);
                const chain = unwrapChain(url);
                const target = chain.at(-1) ?? null;
                const targetHost = target ? hostOf(target) : null;
                const lands = targetHost ?? host;
                const shown = text ? hostOf(text.startsWith('http') ? text : `https://${text}`) : null;
                const looksLikeUrl = !!text && /^(https?:\/\/)?[\w-]+(\.[\w-]+)+(\/\S*)?$/i.test(text);
                // "support@bank.com" as the text of a mailto: to someone else
                const shownAddress = text && /^[^\s@]+@[\w-]+(\.[\w-]+)+$/.test(text) ? text.toLowerCase() : null;
                const mailsTo = mailtoAddress(target ?? url);
                const mismatch =
                    (looksLikeUrl && !!shown && !!lands && shown !== lands && !lands.endsWith(`.${shown}`)) ||
                    (!!shownAddress && /^mailto:/i.test(target ?? url) && shownAddress !== mailsTo);
                const key = `${url}\n${text}`;
                if (!links.has(key)) links.set(key, { url, host, text, target, chain: chain.map((step) => ({ url: step, host: hostOf(step) })), targetHost, mismatch, decoded: decodeTracking(target ?? url) });
            }
        } else {
            for (const m of part.text.matchAll(/\b(?:https?:\/\/|mailto:)[^\s<>"')\]]+/gi)) {
                const url = m[0].replace(/[.,;:!?]+$/, '');
                if ([...links.values()].some((l) => l.url === url)) continue;
                const chain = unwrapChain(url);
                const target = chain.at(-1) ?? null;
                links.set(url, { url, host: hostOf(url), text: null, target, chain: chain.map((step) => ({ url: step, host: hostOf(step) })), targetHost: target ? hostOf(target) : null, mismatch: false, decoded: decodeTracking(target ?? url) });
            }
        }
    }
    return [...links.values()];
}

/** Query parameters redirectors put the real address in, most specific first. */
const TARGET_PARAMS = ['url', 'u', 'a', 'q', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'redirect_uri', 'link', 'r'];

/**
 * Where a link-protection or tracking redirect really goes, following nested
 * wrappers (Safe Links around Proofpoint, say). Null when the URL isn't one.
 */
export function unwrapLink(url: string): string | null {
    return unwrapChain(url).at(-1) ?? null;
}

/** Each address a wrapped link redirects through, in order, ending with where it lands. Empty when it isn't one. */
export function unwrapChain(url: string): string[] {
    const chain: string[] = [];
    let current = url;
    for (let depth = 0; depth < 5; depth++) {
        const next = unwrapOnce(current);
        if (!next || next === current || chain.includes(next)) break;
        chain.push(next);
        current = next;
    }
    return chain;
}

function unwrapOnce(url: string): string | null {
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        return null;
    }
    // Proofpoint v3: https://urldefense.com/v3/__https://example.com/__;!!…
    const v3 = /^https?:\/\/[^/]*urldefense\.com\/v3\/__(.+?)__;/i.exec(url);
    if (v3) return v3[1];
    // Proofpoint v2: ?u=https-3A__example.com_path (- for %, _ for /)
    if (parsed.hostname.endsWith('urldefense.proofpoint.com')) {
        const u = parsed.searchParams.get('u');
        if (u) {
            try {
                return decodeURIComponent(u.replace(/-/g, '%').replace(/_/g, '/'));
            } catch {
                return null;
            }
        }
    }
    // Cisco Secure Email: https://secure-web.cisco.com/<token>/https%3A%2F%2Fexample.com%2F (encoded once more when nested)
    if (parsed.hostname === 'secure-web.cisco.com') {
        let target = /^https?:\/\/[^/]+\/[^/]+\/(.+)$/i.exec(url)?.[1];
        for (let i = 0; target && i < 3 && !/^https?:\/\//i.test(target); i++) {
            try {
                target = decodeURIComponent(target);
            } catch {
                return null;
            }
        }
        if (target && /^https?:\/\/[^/\s]/i.test(target)) return target;
    }
    // Amazon SES click tracking: https://…awstrack.me/L0/https:%2F%2Fexample.com%2F/2/<id>/<signature>
    if (parsed.hostname.endsWith('.awstrack.me')) {
        const segment = /^\/C?L0\/([^/]+)/.exec(parsed.pathname)?.[1];
        if (segment) {
            try {
                const target = decodeURIComponent(segment);
                if (/^https?:\/\/[^/\s]/i.test(target)) return target;
            } catch {
                return null;
            }
        }
    }
    // Adobe click tracking: https://….adobe.com/api/mailings/click/<base32 JSON with a "url" field>
    if (parsed.hostname === 'adobe.com' || parsed.hostname.endsWith('.adobe.com')) {
        const token = /\/mailings\/click\/([A-Z2-7]+=*)/i.exec(parsed.pathname)?.[1];
        const bytes = token ? decodeBase32(token) : null;
        if (bytes) {
            try {
                const target = JSON.parse(new TextDecoder().decode(bytes))?.url;
                // Whatever was clicked: web pages, but also mailto: and tel: links
                if (typeof target === 'string' && /^(https?:\/\/[^/\s]|mailto:|tel:)/i.test(target)) return target;
            } catch {
                return null;
            }
        }
    }
    for (const name of TARGET_PARAMS) {
        const value = parsed.searchParams.get(name)?.trim();
        if (value && /^https?:\/\/[^/\s]/i.test(value)) return value;
    }
    // Home-made trackers (e.g. …supabase.co/functions/v1/track/click?u=aHR0cHM6Ly9…) put the address in base64
    for (const name of TARGET_PARAMS) {
        const value = parsed.searchParams.get(name)?.trim();
        const decoded = value ? decodeBase64Text(value) : null;
        if (decoded && /^https?:\/\/[^/\s]+\S*$/i.test(decoded)) return decoded;
    }
    return null;
}

/** Standard or URL-safe base64, padding optional, as text. Null when it isn't base64 or isn't printable. */
function decodeBase64Text(value: string): string | null {
    // searchParams turns an unescaped "+" into a space
    const clean = value.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (!/^[A-Za-z0-9+/]+$/.test(clean) || clean.length % 4 === 1) return null;
    try {
        const bytes = Uint8Array.from(atob(clean + '='.repeat((4 - (clean.length % 4)) % 4)), (c) => c.charCodeAt(0));
        const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        return /^[^\x00-\x1f\x7f]+$/.test(text) ? text : null;
    } catch {
        return null;
    }
}

/**
 * Click-tracking links that carry only ids, not the destination (that stays on
 * the tracker's servers). Decoding them still shows which message and link
 * were clicked, for an abuse report. Null when the URL isn't one.
 */
export function decodeTracking(url: string): DecodedTracking | null {
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        return null;
    }
    // turboSMTP: https://serversmtpurl.com/tracking-<x>/<token>, token = ROT13(base64(ROT13("id=<message>&linkid=<link>")))
    if (parsed.hostname === 'serversmtpurl.com' || parsed.hostname.endsWith('.serversmtpurl.com')) {
        const token = /^\/tracking-[^/]+\/([A-Za-z0-9+/_-]+=*)/.exec(parsed.pathname)?.[1];
        if (!token) return null;
        try {
            const base64 = rot13(token).replace(/-/g, '+').replace(/_/g, '/');
            const text = rot13(atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4)));
            if (/^[\x20-\x7e]+$/.test(text)) return { service: 'turboSMTP', text };
        } catch {
            return null;
        }
    }
    return null;
}

function rot13(text: string): string {
    return text.replace(/[a-z]/gi, (c) => {
        const base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
    });
}

/** RFC 4648 base32 (A–Z, 2–7), padding optional. Null on a bad character. */
function decodeBase32(text: string): Uint8Array | null {
    const clean = text.toUpperCase().replace(/=+$/, '');
    const out: number[] = [];
    let bits = 0;
    let value = 0;
    for (const char of clean) {
        const index = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
        if (index < 0) return null;
        value = (value << 5) | index;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push((value >>> bits) & 0xff);
        }
    }
    return new Uint8Array(out);
}

/** The first address in a mailto: link, lower-cased. Null when there isn't one. */
function mailtoAddress(url: string): string | null {
    let address = url.replace(/^mailto:/i, '').split(/[?,]/)[0];
    try {
        address = decodeURIComponent(address);
    } catch {
        // keep it as written
    }
    address = address.trim().toLowerCase();
    return address.lastIndexOf('@') > 0 ? address : null;
}

function hostOf(url: string): string | null {
    // mailto: goes to the domain of the (first) address; tel: goes nowhere on the web
    if (/^mailto:/i.test(url)) {
        const address = mailtoAddress(url);
        return address ? address.slice(address.lastIndexOf('@') + 1).replace(/\.$/, '') || null : null;
    }
    if (/^tel:/i.test(url)) return null;
    try {
        return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
    } catch {
        return null;
    }
}

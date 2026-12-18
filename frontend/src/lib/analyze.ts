import { parseAddressList, type Mailbox } from './address';
import { summarizeAuth, type AuthSummary } from './auth';
import { detectServices, explainHeaders, type DetectedService, type ExplainedHeader } from './explain';
import { findHeader, splitMessage, type HeaderField, type RawMessage } from './message';
import { parseMime, type MimePart } from './mime';
import { buildRoute, type Route } from './route';
import { handoffIndex } from './sides';

export interface Analysis {
    message: RawMessage;
    subject: string | null;
    from: Mailbox | null;
    to: Mailbox[];
    route: Route;
    auth: AuthSummary;
    services: DetectedService[];
    headers: ExplainedHeader[];
    /** Null when only headers were pasted. */
    mime: MimePart | null;
    /** Index of the hop where the recipient's side took over (see sides.ts). */
    handoff: number | null;
    /** The body was rebuilt (from an Outlook .msg), so it can't be checked against DKIM's body hash. */
    bodyRebuilt: boolean;
    /** The headers DKIM signatures are checked against: as received, even when the message's own were adjusted for a rebuilt body. */
    dkimHeaders: HeaderField[];
}

/** Everything the page shows, worked out from the message source alone (no network). */
/** `repair`: read a source whose header folding was flattened (see splitMessage). */
export function analyze(source: string, { bodyRebuilt = false, receivedHeaders, repair = false }: { bodyRebuilt?: boolean; receivedHeaders?: string; repair?: boolean } = {}): Analysis {
    const message = splitMessage(source, { repair });
    const { headers } = message;
    let dkimHeaders = headers;
    if (receivedHeaders?.trim()) {
        try {
            dkimHeaders = splitMessage(receivedHeaders, { repair }).headers;
        } catch {
            // Unreadable on its own: fall back to the message's headers.
        }
    }
    const route = buildRoute(headers);
    const auth = summarizeAuth(headers);
    const handoff = handoffIndex(headers, route);
    const context = { headers, route, auth, handoff };
    const services = detectServices(context);

    return {
        message,
        subject: findHeader(headers, 'subject')?.decoded ?? null,
        from: parseAddressList(findHeader(headers, 'from')?.decoded ?? '')[0] ?? null,
        to: parseAddressList(findHeader(headers, 'to')?.decoded ?? ''),
        route,
        auth,
        services,
        headers: explainHeaders(context, services),
        mime: message.hasBody && message.body.trim() ? parseMime(headers, message.body, '', 0, repair) : null,
        handoff,
        bodyRebuilt,
        dkimHeaders,
    };
}

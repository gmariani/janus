/*
 * Hands an attachment to .chimera, the file inspector, in a new tab. Nothing is uploaded: the two tabs talk over a
 * BroadcastChannel, which only pages of the same origin can join. (.chimera's Cross-Origin-Opener-Policy cuts
 * window.opener, and its Content-Security-Policy blocks fetching another page's blob: URL.)
 *
 * The exchange, on the channel `chimera-open:<id>`, where <id> comes from the new tab's address (#receive=<id>):
 *   .chimera -> { type: 'ready' }        it's listening
 *   .janus   -> { type: 'file', file }   a File: the name and the decoded bytes
 *   .chimera -> { type: 'received' }     it has the file, so both close the channel
 */

/** How long to wait for .chimera to take the file before giving up on it. */
const GIVE_UP_AFTER = 2 * 60_000;

/** .chimera's address, or null when it isn't configured or is on another origin, where the hand-over can't work. */
export function chimeraAddress(configured: string | undefined, page: string): URL | null {
    if (!configured) return null;
    try {
        const url = new URL(configured, page);
        return url.origin === new URL(page).origin ? url : null;
    } catch {
        return null;
    }
}

/** Offers the file on the channel until .chimera says it has it. */
export function offerFile(id: string, file: File): void {
    const channel = new BroadcastChannel(`chimera-open:${id}`);
    const timer = setTimeout(() => channel.close(), GIVE_UP_AFTER);
    channel.onmessage = ({ data }: MessageEvent<{ type?: string } | null>) => {
        if (data?.type === 'ready') channel.postMessage({ type: 'file', file });
        if (data?.type === 'received') {
            clearTimeout(timer);
            channel.close();
        }
    };
}

/** Opens .chimera in a new tab and gives it the file. Call it from a click, or the browser blocks the tab. */
export function openInChimera(address: URL, file: File): void {
    // Not crypto.randomUUID, which plain-http pages don't have.
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
    offerFile(id, file);
    const url = new URL(address);
    url.hash = `receive=${id}`;
    window.open(url, '_blank', 'noopener');
}

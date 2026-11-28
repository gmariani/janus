import { useLayoutEffect, useRef, useState } from 'react';
import { delayLabel, formatInZone, formatLocal } from '../lib/format';
import { describeProtocol } from '../lib/received';
import type { Hop } from '../lib/route';
import type { Stop } from '../lib/stops';
import { securityIcon } from './facts';
import { DomainLink, IpLabel, useLookup } from './links';
import { Tip } from './ui';

/** A wrapped arrow, drawn over the flow: from the end of one row round to the left side of the next row's first stop. */
interface Turn {
    d: string;
    head: string;
    color: string;
    dashed: boolean;
}

/**
 * The simplified path: origin → each receiving server, with what each link
 * between them used (TLS or not, protocol, delay). Each stop travels with the
 * link leaving it, so a row always ends on an arrow; when the flow wraps, that
 * arrow turns back under the row and into the left of the next one.
 * Narrow screens show a vertical timeline instead.
 */
export function RouteFlow({ stops, compact = false }: { stops: Stop[]; compact?: boolean }) {
    const ref = useRef<HTMLOListElement>(null);
    const [turns, setTurns] = useState<{ wrapped: number[]; paths: Turn[] }>({ wrapped: [], paths: [] });

    useLayoutEffect(() => {
        const ol = ref.current;
        if (!ol) return;
        const measure = () => {
            const next = measureTurns(ol);
            setTurns((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
        };
        measure();
        // Rows change with the width, and with stops growing as locations load in.
        const observer = new ResizeObserver(measure);
        observer.observe(ol);
        for (const child of ol.children) observer.observe(child);
        return () => observer.disconnect();
    }, [stops, compact]);

    if (!stops.length) return <p className="text-body-secondary">No Received headers: there's no route to show. (Headers pasted from a sent-items copy often have none.)</p>;
    return (
        <ol ref={ref} className={`route-flow ${compact ? 'route-flow--compact' : ''}`} aria-label="Route the message took">
            {stops.map((stop, i) => {
                const next = stops[i + 1];
                const wrapped = turns.wrapped.includes(i);
                return (
                    <li key={i} className="route-seg">
                        <StopNode stop={stop} number={i + 1} last={!next} compact={compact} />
                        {next && (next.hopIn ? <Link hop={next.hopIn} compact={compact} wrapped={wrapped} /> : stop.original === 'record-only' && <UnrecordedLink wrapped={wrapped} />)}
                    </li>
                );
            })}
            {turns.paths.length > 0 && (
                <svg className="route-turns" aria-hidden="true">
                    {turns.paths.map((t, i) => (
                        <g key={i} style={{ color: t.color }}>
                            <path d={t.d} fill="none" stroke="currentColor" strokeWidth="1" strokeDasharray={t.dashed ? '4 3' : undefined} />
                            <polygon points={t.head} fill="currentColor" />
                        </g>
                    ))}
                </svg>
            )}
        </ol>
    );
}

/**
 * Where a row ends on an arrow and the next stop starts a new row: the path
 * from that arrow, right, down into the gap between the rows, left past the
 * first stop, down, and right into that stop's left side.
 */
function measureTurns(ol: HTMLOListElement): { wrapped: number[]; paths: Turn[] } {
    const none = { wrapped: [], paths: [] };
    // The vertical timeline (narrow screens) never wraps.
    if (getComputedStyle(ol).flexDirection === 'column') return none;
    const o = ol.getBoundingClientRect();
    const segs = [...ol.children].filter((c): c is HTMLElement => c.classList.contains('route-seg'));
    const wrapped: number[] = [];
    const paths: Turn[] = [];
    segs.forEach((seg, i) => {
        const next = segs[i + 1];
        if (!next || next.offsetTop <= seg.offsetTop + 1) return;
        const link = seg.querySelector<HTMLElement>('.route-link');
        const arrow = link?.querySelector<HTMLElement>('.route-arrow');
        const stop = next.querySelector<HTMLElement>('.route-stop');
        if (!link || !arrow || !stop) return;
        const a = arrow.getBoundingClientRect();
        const s = stop.getBoundingClientRect();
        const rowTop = seg.getBoundingClientRect().top;
        const rowBottom = Math.max(...segs.filter((x) => x.offsetTop === seg.offsetTop).map((x) => x.getBoundingClientRect().bottom));
        const x0 = a.left - o.left;
        const y0 = a.top - o.top;
        const xRight = a.right - o.left + 6;
        const yGap = (rowBottom + s.top) / 2 - o.top;
        const xLeft = s.left - o.left - 14;
        // Into the next stop at the same height the arrow left its row, kept inside the stop.
        const yIn = Math.min(s.top + (a.top - rowTop), s.bottom - 12) - o.top;
        const xIn = s.left - o.left;
        wrapped.push(i);
        paths.push({
            d: `M${x0},${y0}H${xRight}V${yGap}H${xLeft}V${yIn}H${xIn - 6}`,
            head: `${xIn},${yIn} ${xIn - 7},${yIn - 4} ${xIn - 7},${yIn + 4}`,
            color: getComputedStyle(link).color,
            dashed: link.classList.contains('route-link--unrecorded'),
        });
    });
    return { wrapped, paths };
}

function StopNode({ stop, number, last, compact }: { stop: Stop; number: number; last: boolean; compact: boolean }) {
    const lookup = useLookup();
    const info = stop.ip && lookup.status === 'ready' ? lookup.data.ips[stop.ip] : undefined;
    const location = info?.location;
    const role = stop.original ? 'Original sender' : number === 1 ? 'Origin' : last ? 'Delivered' : stop.sender ? 'Sending server' : 'Relay';
    const roleTip = stop.original
        ? `Microsoft 365 recorded this as the server that really sent the message, before it passed through a gateway on its way in (Enhanced Filtering, X-MS-Exchange-ExternalOriginalInternetSender).${stop.original === 'record-only' ? " It isn't in the Received headers." : ''} It's the one whose network to report.`
        : "The last server outside the recipient's provider: it handed the message over. Its address can't be faked by the sender; it's the one SPF and reverse DNS check, and whose network to report.";
    return (
        <div className={`route-stop ${number === 1 ? 'route-stop--origin' : ''} ${last ? 'route-stop--last' : ''} ${stop.sender ? 'route-stop--sender' : ''}`}>
            <div className="route-stop-head">
                <span className="route-step">{number}</span>
                {stop.sender ? (
                    <Tip label={roleTip}>
                        <span className="route-role dotted">{role}</span>
                    </Tip>
                ) : (
                    <span className="route-role">{role}</span>
                )}
            </div>
            <div className="route-name text-break">{stop.name ? <DomainLink domain={stop.name} /> : <span className="text-body-secondary">Unknown</span>}</div>
            {stop.alsoKnownAs && !compact && <div className="small text-body-secondary text-break">also known as {stop.alsoKnownAs}</div>}
            {stop.ip && (
                <div className="small">
                    <IpLabel ip={stop.ip} />
                    {stop.ipSource === 'dns' && (
                        <Tip label="Not in the headers: this is the host name's address in DNS today.">
                            <span className="text-body-secondary ms-1 dotted">(DNS today)</span>
                        </Tip>
                    )}
                </div>
            )}
            {location && (
                <div className="small text-body-secondary">
                    {[location.city, location.country].filter(Boolean).join(', ')}
                    {location.org && !compact && <div className="text-truncate" title={location.org}>{location.org}</div>}
                </div>
            )}
            {info && !info.public && <div className="small text-body-secondary">Private network</div>}
            {stop.internal && !compact && (
                <Tip label="The name (and address) this server has inside its own network, from the header it wrote. The next server saw it under the public name above.">
                    <div className="small text-body-secondary text-break">
                        inside its network: {stop.internal.name}
                        {stop.internal.ip && ` (${stop.internal.ip})`}
                    </div>
                </Tip>
            )}
            {stop.software && <span className="badge text-bg-secondary mt-1">{stop.software}</span>}
            {stop.localHops.length > 0 && !compact && (
                <div className="small text-body-secondary mt-1">
                    then handed off internally:{' '}
                    {stop.localHops.map((h) => `${h.by?.name && h.by.name.toLowerCase() !== stop.name?.toLowerCase() ? h.by.name : (h.protocol ?? 'local')}${h.delay !== null ? ` (${delayLabel(h.delay)})` : ''}`).join(', ')}
                </div>
            )}
        </div>
    );
}

/** Between Microsoft's recorded original sender and the first Received hop: nothing in the headers says how it got there. */
function UnrecordedLink({ wrapped }: { wrapped: boolean }) {
    const label = "Not in the Received headers: the message went from the original sender to the gateway, but no header records how.";
    return (
        <div className={`route-link route-link--unrecorded link-unknown ${wrapped ? 'route-link--wrapped' : ''}`} aria-label={label}>
            <Tip label={label}>
                <div className="route-link-inner">
                    <i className="bi bi-question-circle route-link-icon" />
                    <span className="route-link-label">Not recorded</span>
                    <span className="route-arrow" aria-hidden="true" />
                </div>
            </Tip>
        </div>
    );
}

function Link({ hop, compact, wrapped }: { hop: Hop; compact: boolean; wrapped: boolean }) {
    const s = securityIcon(hop.security);
    // Only the version fits on the arrow; the cipher goes in the tooltip.
    const tls = hop.tls ? hop.tls.version || hop.tls.note || 'TLS' : null;
    const details = [
        `${s.label}${tls ? `: ${[tls, hop.tls?.cipher].filter(Boolean).join(', ')}` : ''}`,
        hop.protocol && `${hop.protocol}${describeProtocol(hop.protocol) ? ` — ${describeProtocol(hop.protocol)}` : ''}`,
        hop.authenticated && `Sender logged in${hop.authenticated !== 'yes' ? ` as ${hop.authenticated}` : ''}`,
        hop.date && `${formatInZone(hop.date.time, hop.date.offset)}\nYour time: ${formatLocal(hop.date.time)}`,
        ...hop.warnings,
    ]
        .filter(Boolean)
        .join('\n');
    return (
        <div className={`route-link ${s.className} ${wrapped ? 'route-link--wrapped' : ''}`} aria-label={details}>
            <Tip label={details}>
                <div className="route-link-inner">
                    <i className={`bi ${s.icon} route-link-icon`} />
                    <span className="route-link-label">{tls ?? s.label}</span>
                    {!compact && hop.protocol && <span className="route-link-protocol">{hop.protocol}</span>}
                    {hop.delay !== null && <span className="route-link-delay">{delayLabel(hop.delay)}</span>}
                    {hop.warnings.length > 0 && <i className="bi bi-exclamation-triangle-fill text-warning" />}
                    <span className="route-arrow" aria-hidden="true" />
                </div>
            </Tip>
        </div>
    );
}

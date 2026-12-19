import { useMemo, type ReactNode } from 'react';
import { Alert } from 'react-bootstrap';
import { GroupMailSection } from '../components/GroupMail';
import { GoogleMap, type MapMarker } from '../components/GoogleMap';
import { EmailLink, useLookup } from '../components/links';
import { RouteFlow } from '../components/RouteFlow';
import { Await, Dl, HelpButton, Muted, SectionTitle } from '../components/ui';
import type { Analysis } from '../lib/analyze';
import { formatInZone, formatLocal, locationLabel, secondsToTime } from '../lib/format';
import { findHeader } from '../lib/message';
import { parseDate } from '../lib/date';
import { parseAddressList } from '../lib/address';
import { withResolvedIps, type Stop } from '../lib/stops';
import { AuthOverview } from './AuthTab';
import { TONE_CLASS } from '../components/facts';
import { WhereToReport, WhoSentIt } from '../components/SenderReport';
import { LookalikeAlert } from '../components/Lookalikes';
import type { LookalikeFinding } from '../lib/lookalike';
import type { AsyncState, NetworkInfo } from '../types';
import type { LiveAuth } from '../lib/liveAuth';

type Row = [ReactNode, ReactNode];

export function SummaryTab({
    analysis,
    stops,
    networks,
    live,
    lookalikes,
    onShowTab,
}: {
    analysis: Analysis;
    stops: Stop[];
    networks: AsyncState<Record<string, NetworkInfo | null>>;
    live: AsyncState<LiveAuth>;
    lookalikes: LookalikeFinding[];
    onShowTab: (tab: string) => void;
}) {
    const { route, services } = analysis;
    const headers = analysis.message.headers;
    const date = parseDate(findHeader(headers, 'date')?.value);
    const replyTo = parseAddressList(findHeader(headers, 'reply-to')?.decoded ?? '')[0];
    const deliveredTo = findHeader(headers, 'delivered-to')?.value ?? findHeader(headers, 'x-original-to')?.value ?? findHeader(headers, 'envelope-to')?.value;
    const returnPath = findHeader(headers, 'return-path')?.value.replace(/^<|>$/g, '');

    const rows: Row[] = [
        ['From', analysis.from ? <Mailbox name={analysis.from.name} address={analysis.from.address} /> : <Muted>Not set</Muted>],
        ['To', analysis.to.length ? analysis.to.map((m, i) => <div key={i}><Mailbox name={m.name} address={m.address} /></div>) : <Muted>Not set (hidden recipients)</Muted>],
    ];
    if (replyTo && replyTo.address.toLowerCase() !== analysis.from?.address.toLowerCase()) rows.push(['Reply-To', <Mailbox name={replyTo.name} address={replyTo.address} />]);
    if (deliveredTo) rows.push(['Delivered to', <EmailLink address={deliveredTo.trim()} />]);
    if (returnPath) rows.push(['Bounces to', <EmailLink address={returnPath} />]);
    rows.push([
        'Date',
        date ? (
            <>
                {formatInZone(date.time, date.offset)}
                <div className="small text-body-secondary">Your time: {formatLocal(date.time)}</div>
            </>
        ) : (
            <Muted>Not set</Muted>
        ),
    ]);
    if (route.totalSeconds !== null) rows.push(['Delivery time', `${secondsToTime(Math.abs(route.totalSeconds))}${route.totalSeconds < 0 ? ' (clocks disagree)' : ''}`]);
    rows.push([
        'Services',
        services.length ? (
            services.slice(0, 5).map((s) => (
                <div key={s.service.name}>
                    {s.service.name} <Muted>· {s.service.kind}{s.side === 'sending' ? ' · sending side' : s.side === 'receiving' ? ' · receiving side' : ''}</Muted>
                </div>
            ))
        ) : (
            <Muted>None recognized</Muted>
        ),
    ]);
    const spam = analysis.headers.filter((h) => h.summary && (h.info?.category === 'spam' || /-verdict$/.test(h.field.key)));
    rows.push(['Spam filtering', spam.length ? spam.slice(0, 4).map((h) => <div key={h.field.index}>{h.summary}</div>) : <Muted>No verdicts in the headers</Muted>]);

    const notes = useMemo(() => collectNotes(analysis), [analysis]);
    const liveData = live.status === 'ready' ? live.data : null;

    return (
        <>
            <LookalikeAlert findings={lookalikes} />
            {/* The overview and its map: two cells of one section. */}
            <section className="frame-section">
                <div className="cell-row">
                    <div className="cell cell--overview">
                        <SectionTitle>Overview</SectionTitle>
                        <div className="bd-group row">
                            <Dl labelCols={3} rows={rows} />
                        </div>
                    </div>
                    <div className="cell cell--map">
                        <SummaryMap stops={stops} />
                    </div>
                </div>
            </section>

            <GroupMailSection analysis={analysis} />

            <SectionTitle>
                Route <HelpButton>The simplified path, from the first server on record to the mailbox. See the Route tab for each hop's details.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                <RouteFlow stops={stops} compact />
                <div className="mt-3">
                    <MoreButton onClick={() => onShowTab('route')} />
                </div>
            </div>

            <WhoSentIt analysis={analysis} networks={networks} live={live} />

            <SectionTitle>
                Authentication <HelpButton>As checked by the receiving server. DMARC is what ties the From address to the real sender.</HelpButton>
            </SectionTitle>
            <AuthOverview analysis={analysis} live={live} footer={<MoreButton onClick={() => onShowTab('auth')} />} />

            <WhereToReport analysis={analysis} networks={networks} live={liveData} />

            {notes.length > 0 && (
                <>
                    <SectionTitle>Delivery notes</SectionTitle>
                    <div className="bd-group row">
                        <ul className="notes mb-0">
                            {notes.map((n, i) => (
                                <li key={i} className={TONE_CLASS[n.tone]}>
                                    {n.text}
                                </li>
                            ))}
                        </ul>
                    </div>
                </>
            )}
            {analysis.message.warnings.length > 0 && (
                <Alert variant="secondary" className="mt-4 small">
                    Some lines couldn't be read cleanly; see the Raw tab.
                </Alert>
            )}
        </>
    );
}

function Mailbox({ name, address }: { name: string | null; address: string }) {
    return (
        <>
            {name && <strong className="me-1">{name}</strong>}
            <span className={name ? 'text-body-secondary' : ''}>
                {name && '<'}
                <EmailLink address={address} />
                {name && '>'}
            </span>
        </>
    );
}

/** Opens the tab with the full details of the section above it. */
function MoreButton({ onClick }: { onClick: () => void }) {
    return (
        <button type="button" className="btn btn-outline-light btn-sm" onClick={onClick}>
            More <i className="bi bi-arrow-right ms-1" />
        </button>
    );
}

function SummaryMap({ stops }: { stops: Stop[] }) {
    const lookup = useLookup();
    return (
        <Await state={lookup} label="Locating servers">
            {(data) => {
                const located = withResolvedIps(stops, data)
                    .map((stop, i) => ({ stop, i, location: stop.ip ? data.ips[stop.ip]?.location : null }))
                    .filter((s) => s.location?.lat != null && s.location.lon != null);
                const markers: MapMarker[] = located.map(({ stop, i, location }) => ({
                    lat: location!.lat as number,
                    lng: location!.lon as number,
                    label: String(i + 1),
                    title: stop.name ?? '',
                    lines: [{ strong: `${i + 1}.`, text: stop.name ?? stop.ip ?? '' }, { strong: 'Location:', text: locationLabel(location) }],
                }));
                return <GoogleMap markers={markers} zoom={3} path className="map-single" />;
            }}
        </Await>
    );
}

interface Note {
    text: string;
    tone: 'good' | 'bad' | 'warn' | 'info' | 'muted';
}

/** Delivery problems worth reading: authentication and sender findings have their own sections above. */
function collectNotes(analysis: Analysis): Note[] {
    const notes: Note[] = [];
    for (const warning of analysis.route.warnings) notes.push({ tone: 'warn', text: warning });
    for (const hop of analysis.route.hops) for (const w of hop.warnings) notes.push({ tone: 'warn', text: `Hop ${hop.number}: ${w}` });
    return notes;
}

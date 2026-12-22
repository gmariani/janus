import { Badge, Spinner } from 'react-bootstrap';
import type { Analysis } from '../lib/analyze';
import { checkedAuth, type LiveAuth } from '../lib/liveAuth';
import { authVerdict } from '../tabs/AuthTab';
import { senderReport, type Identity, type ReportTarget } from '../lib/sender';
import type { AsyncState, NetworkInfo } from '../types';
import { TONE_CLASS } from './facts';
import { DomainLink, EmailLink, IpLabel } from './links';
import { CopyButton, CopyTextButton, HelpButton, Muted, SectionTitle, Tip } from './ui';

type Networks = AsyncState<Record<string, NetworkInfo | null>>;

function useReport(analysis: Analysis, networks: Networks, live: LiveAuth | null) {
    // The same results as the Authentication summary: live checks fill gaps and overrule claims that don't hold up.
    return senderReport({ ...analysis, auth: checkedAuth(analysis.auth, live).auth }, networks.status === 'ready' ? networks.data : null);
}

/** Shown in the middle column beside the server itself; the rest of `actual` has a place of its own. */
const ACCOUNT_LABELS = new Set(['Account', 'Microsoft 365 organization']);

/**
 * Is it genuine: what the message says, the server that really sent it, and
 * the verdict that ties the two together, then anything that doesn't add up.
 */
export function WhoSentIt({ analysis, networks, live }: { analysis: Analysis; networks: Networks; live: AsyncState<LiveAuth> }) {
    const report = useReport(analysis, networks, live.status === 'ready' ? live.data : null);
    const verdict = authVerdict(analysis, live);
    const server: Identity[] = [
        ...(report.server?.name ? [{ label: 'Server name', value: report.server.name, kind: 'domain' as const, hint: report.server.hint }] : []),
        ...(report.server?.ip ? [{ label: 'Server IP', value: report.server.ip, kind: 'ip' as const }] : []),
        ...report.actual.filter((i) => ACCOUNT_LABELS.has(i.label)),
    ];
    return (
        <>
            <SectionTitle>
                Sender <HelpButton>The From line is written by the sender and can say anything. The middle column is what the servers along the way recorded: the server that handed it over and, when recorded, the account that logged in. The verdict says whether the From address holds up. The Route, Authentication and Headers tabs have the details.</HelpButton>
            </SectionTitle>
            <section className="frame-section">
                <div className="cell-row">
                    <div className="cell cell--third">
                        <h3 className="group-heading">What it says</h3>
                        {report.claimed.length ? <IdentityList items={report.claimed} /> : <Muted>No From address</Muted>}
                    </div>
                    <div className="cell cell--third">
                        <h3 className="group-heading">Who really sent it</h3>
                        {server.length ? <IdentityList items={server} /> : <Muted>No server on record</Muted>}
                    </div>
                    <div className="cell cell--third">
                        <h3 className="group-heading">Is it genuine?</h3>
                        <dl className="row facts mb-0">
                            <div className="contents">
                                <dt className="col-sm-4">Verdict</dt>
                                <dd className="col-sm-8">
                                    <Badge bg={verdict.variant}>
                                        <i className={`bi ${verdict.icon} me-1`} />
                                        {verdict.title.replace(/\.$/, '')}
                                    </Badge>
                                </dd>
                            </div>
                            <div className="contents">
                                <dt className="col-sm-4">Reason</dt>
                                <dd className="col-sm-8">{verdict.short}</dd>
                            </div>
                        </dl>
                    </div>
                </div>
                {report.findings.length > 0 && (
                    <div className="cells-foot">
                        <ul className="notes mb-0 ps-3">
                            {report.findings.map((f, i) => (
                                <li key={i} className={TONE_CLASS[f.tone]}>
                                    {f.text}
                                </li>
                            ))}
                        </ul>
                    </div>
                )}
            </section>
        </>
    );
}

/** Who to report it to, in the order most likely to get it stopped. */
export function WhereToReport({ analysis, networks, live }: { analysis: Analysis; networks: Networks; live: LiveAuth | null }) {
    const report = useReport(analysis, networks, live);
    const headers = analysis.message.headers.map((h) => h.raw).join('\n');
    return (
        <>
            <SectionTitle>
                Where to report it{' '}
                <HelpButton>
                    In order: the service that sent it can close the account; the owner of the network it came from can shut down the server; the domain's registrar can suspend the domain. Always include the full headers, not a screenshot or a forward.
                    <br />
                    <br />
                    Network owners and their abuse addresses come live from the regional internet registry (ARIN, RIPE…). Contacts for sending services are from this site's list; if one bounces, check the service's website.
                </HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                <div className="mb-2">
                    <CopyTextButton text={headers} label="Copy headers" />
                </div>
                <ol className="report-targets">
                    {report.targets.map((target, i) => (
                        <Target key={i} target={target} />
                    ))}
                    {networks.status === 'loading' && (
                        <li className="text-body-secondary">
                            <Spinner animation="border" size="sm" className="me-2" />
                            Asking the internet registries who owns the sending network…
                        </li>
                    )}
                    {networks.status === 'error' && <li className="text-body-secondary">Couldn't look up the network owner: {networks.error}</li>}
                </ol>
            </div>
        </>
    );
}

function IdentityList({ items }: { items: Identity[] }) {
    return (
        <dl className="row facts mb-0">
            {items.map((item, i) => (
                <div key={i} className="contents">
                    <dt className="col-sm-4">{item.label}</dt>
                    <dd className="col-sm-8 text-break">
                        <span className={item.tone ? TONE_CLASS[item.tone] : ''}>
                            {item.kind === 'email' ? <EmailLink address={item.value} /> : item.kind === 'ip' ? <IpLabel ip={item.value} showPlace /> : item.kind === 'domain' ? <DomainLink domain={item.value} /> : <Long value={item.value} />}
                        </span>
                        {item.hint && (
                            <Tip label={item.hint}>
                                <i className="bi bi-info-circle fact-hint" aria-label={item.hint} />
                            </Tip>
                        )}
                        {item.details?.map((d) => (
                            <div key={d.label + d.value} className="small">
                                <span className="text-body-secondary">{d.label}:</span> <Long value={d.value} code={d.label !== 'Kind' && d.label !== 'Network owner'} />
                            </div>
                        ))}
                    </dd>
                </div>
            ))}
        </dl>
    );
}

/** Long ids (Feedback-ID, X-SG-EID…) shortened in the middle; hover to see, click the icon to copy. */
function Long({ value, code = false }: { value: string; code?: boolean }) {
    const short = value.length > 48 ? `${value.slice(0, 22)}…${value.slice(-18)}` : value;
    const text = code ? <code>{short}</code> : <span className="font-monospace small">{short}</span>;
    if (short === value) return code ? <code className="text-break">{value}</code> : <>{value}</>;
    return (
        <>
            <Tip label={value}>{text}</Tip>
            <CopyButton text={value} />
        </>
    );
}

function lineCount(text: string): string {
    const n = text.split('\n').length;
    return n === 1 ? '1 line' : `${n} lines`;
}

const SOURCE_BADGE: Record<ReportTarget['source'], string | null> = {
    service: null,
    registry: 'from the registry',
    domain: null,
    general: null,
};

function Target({ target }: { target: ReportTarget }) {
    const subject = 'Abuse report: spam/phishing sent through your service';
    return (
        <li className="report-target">
            <div className="d-flex flex-wrap align-items-center gap-2">
                <strong>{target.who}</strong>
                <Badge bg="secondary">{target.role}</Badge>
                {SOURCE_BADGE[target.source] && <span className="small text-body-secondary">{SOURCE_BADGE[target.source]}</span>}
            </div>
            <div className="text-body-secondary small mb-1">{target.why}</div>
            <div className="d-flex flex-wrap gap-3">
                {target.email && (
                    <span>
                        <i className="bi bi-envelope me-1" />
                        <a href={`mailto:${target.email}?subject=${encodeURIComponent(subject)}`}>{target.email}</a>
                        <CopyButton text={target.email} />
                    </span>
                )}
                {target.url && (
                    <a href={target.url} target="_blank" rel="noopener noreferrer">
                        <i className="bi bi-box-arrow-up-right me-1" />
                        {target.source === 'domain' ? 'Look up the registrar (ICANN)' : target.forms?.length ? 'Spam report form' : 'Report form'}
                    </a>
                )}
                {target.forms?.map((form) => (
                    <a key={form.url} href={form.url} target="_blank" rel="noopener noreferrer">
                        <i className="bi bi-box-arrow-up-right me-1" />
                        {form.label}
                    </a>
                ))}
                {!target.email && !target.url && <Muted>No abuse contact on record: look on their website.</Muted>}
            </div>
            {target.quote.length > 0 && (
                <div className="small mt-1">
                    <span className="text-body-secondary">Quote: </span>
                    {target.quote.map((q, i) => (
                        <span key={i} className="quote-item">
                            {q.name}:{' '}
                            {q.block ? (
                                <>
                                    <span className="text-body-secondary">{lineCount(q.value)}</span>
                                    <CopyButton text={q.value} />
                                </>
                            ) : (
                                <Long value={q.value} code />
                            )}
                        </span>
                    ))}
                </div>
            )}
        </li>
    );
}

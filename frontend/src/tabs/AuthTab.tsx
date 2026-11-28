import type { ReactNode } from 'react';
import { Alert, Badge } from 'react-bootstrap';
import { FactList } from '../components/facts';
import { DomainLink } from '../components/links';
import { Await, CodeBlock, HelpButton, Muted, SectionTitle } from '../components/ui';
import { DkimSection, DmarcSection, LiveNote, ServerSection, SpfSection } from '../components/AuthChecks';
import { checkedAuth, liveVerdicts, withLive, type AuthConflict, type LiveAuth } from '../lib/liveAuth';
import type { AsyncState } from '../types';
import type { Analysis } from '../lib/analyze';
import { sourceLabel, type Verdict, type VerdictSource } from '../lib/auth';
import type { ExplainedHeader } from '../lib/explain';
import type { HeaderField } from '../lib/message';

export const VERDICT_BADGE: Record<Verdict, { bg: string; text?: 'dark'; label: string }> = {
    pass: { bg: 'success', label: 'Pass' },
    fail: { bg: 'danger', label: 'Fail' },
    softfail: { bg: 'warning', text: 'dark', label: 'Soft fail' },
    neutral: { bg: 'secondary', label: 'Neutral' },
    none: { bg: 'secondary', label: 'None' },
    error: { bg: 'warning', text: 'dark', label: 'Error' },
    unknown: { bg: 'dark', label: 'Not checked' },
};

export function VerdictBadge({ verdict, className = '' }: { verdict: Verdict; className?: string }) {
    const b = VERDICT_BADGE[verdict];
    return (
        <Badge bg={b.bg} text={b.text} className={className}>
            {b.label}
        </Badge>
    );
}

export function AuthTab({ analysis, live, onRetry }: { analysis: Analysis; live: AsyncState<LiveAuth>; onRetry: () => void }) {
    const { auth } = analysis;
    const explained = (field: HeaderField) => analysis.headers.find((h) => h.field === field);

    return (
        <>
            <SectionTitle>Overview</SectionTitle>
            <AuthOverview analysis={analysis} live={live} verdict />

            <Await state={live} label="Checking SPF, DKIM keys, DMARC and the sending server" onRetry={onRetry}>
                {(data) => (
                    <>
                        <SpfSection analysis={analysis} live={data} />
                        <DkimSection analysis={analysis} live={data} explained={explained} />
                        <DmarcSection analysis={analysis} live={data} />
                        <ServerSection live={data} />
                    </>
                )}
            </Await>

            <SectionTitle>
                Recorded by servers <HelpButton>The raw results servers wrote into the headers. Each server that checks SPF, DKIM and DMARC can add an Authentication-Results header; the topmost was added last, normally by your own provider: that's the one to trust. Lower ones may have been added (or forged) earlier on the path.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                <details>
                    <summary>
                        {auth.results.length + auth.receivedSpf.length} header{auth.results.length + auth.receivedSpf.length === 1 ? '' : 's'}
                        {auth.arc.length ? ` and ${auth.arc.length} ARC hop${auth.arc.length === 1 ? '' : 's'}` : ''}
                    </summary>
                    {!auth.results.length && <p className="mt-2 mb-0">No Authentication-Results header: the receiving server didn't record its checks.</p>}
                    {auth.results.map((r, i) => (
                        <HeaderBlock key={i} explained={explained(r.header)} title={`${r.authservId || 'Receiving server (no name given)'}${i === 0 ? ' (most recent)' : ''}`} />
                    ))}
                    {auth.receivedSpf.map((spf, i) => (
                        <HeaderBlock key={`spf${i}`} explained={explained(spf.header)} title={`Received-SPF: ${spf.result}`} />
                    ))}
                    {auth.arc.map((set) => (
                        <div key={set.instance} className="mt-3">
                            <h3 className="h6">
                                ARC hop i={set.instance}: sealed by <DomainLink domain={set.seal?.d ?? null} />{' '}
                                <Badge bg={set.seal?.cv === 'fail' ? 'danger' : 'secondary'}>cv={set.seal?.cv ?? '?'}</Badge>{' '}
                                <HelpButton>When a mailing list or forwarder changes a message, DKIM breaks. ARC lets each forwarder record the results it saw and seal them, so the final receiver can choose to trust them.</HelpButton>
                            </h3>
                            {set.results && <HeaderBlock explained={explained(set.results.header)} title="Results this forwarder saw" />}
                        </div>
                    ))}
                </details>
            </div>
            {live.status === 'error' && auth.dkim.length > 0 && (
                <>
                    <SectionTitle>DKIM signatures</SectionTitle>
                    <div className="bd-group row">
                        {auth.dkim.map((sig, i) => (
                            <HeaderBlock key={i} explained={explained(sig.header)} title={`${sig.domain ?? 'Unknown domain'}${sig.selector ? ` · selector ${sig.selector}` : ''}`} />
                        ))}
                    </div>
                </>
            )}
        </>
    );
}

/** The plain-English conclusion: did the From domain hold up? With the live checks once they're in. */
export function authVerdict(recorded: Analysis, live: AsyncState<LiveAuth>) {
    const data = live.status === 'ready' ? live.data : null;
    const { conflicts } = checkedAuth(recorded.auth, data);
    // The headline still says what the headers claimed, and that it doesn't hold up.
    return authHeadline({ ...recorded, auth: withLive(recorded.auth, data) }, conflicts);
}

/** The verdict as one line: a badge, then why. */
export function AuthVerdict({ analysis, live }: { analysis: Analysis; live: AsyncState<LiveAuth> }) {
    const headline = authVerdict(analysis, live);
    return (
        <div className="auth-verdict">
            <Badge bg={headline.variant}>
                <i className={`bi ${headline.icon} me-1`} />
                {headline.title.replace(/\.$/, '')}
            </Badge>
            <span>{headline.text}</span>
        </div>
    );
}

/**
 * SPF / DKIM / DMARC as three cells of one section, with the verdict above
 * them when it isn't shown elsewhere, and notes and `footer` under them.
 */
export function AuthOverview({ analysis: recorded, live, verdict = false, footer }: { analysis: Analysis; live: AsyncState<LiveAuth>; verdict?: boolean; footer?: ReactNode }) {
    // Fill in what no server recorded with this page's own live checks.
    const data = live.status === 'ready' ? live.data : null;
    const now = data ? liveVerdicts(recorded.auth, data) : null;
    // A recorded pass that can't be backed up isn't shown as a pass: the cards show what checks out now.
    const { auth, conflicts } = checkedAuth(recorded.auth, data);
    const conflicted = (method: AuthConflict['method']) => conflicts.some((c) => c.method === method);
    const viaArc = [auth.spf.source, auth.dkimVerdict.source, auth.dmarc.source].find((s) => s && s.arc !== null);
    const nowState = (v: { verdict: Verdict } | null | undefined, why: string): LiveState =>
        live.status === 'loading' || live.status === 'idle' ? { status: 'pending' } : live.status === 'error' ? { status: 'failed', why: live.error } : v ? { status: 'done', verdict: v.verdict } : { status: 'failed', why };

    const cards = (
        <>
            <AuthCard
                title={<abbr title="Sender Policy Framework">SPF</abbr>}
                verdict={auth.spf.verdict}
                recorded={recorded.auth.spf}
                conflict={conflicted('SPF')}
                now={nowState(now?.spf, 'no public IP for the sending server')}
                help="SPF: the domain in the envelope sender (Return-Path) publishes which servers may send for it. The receiver checks the IP of the server that connected against that list."
            >
                <SpfText auth={auth} />
            </AuthCard>
            <AuthCard
                title={<abbr title="DomainKeys Identified Mail">DKIM</abbr>}
                verdict={auth.dkimVerdict.verdict}
                recorded={recorded.auth.dkimVerdict}
                conflict={conflicted('DKIM')}
                now={nowState(now?.dkimVerdict, 'no signature to check')}
                help="DKIM: a signature made with a key the signing domain publishes in DNS. A valid one proves that domain sent (or approved) the message and that the signed parts weren't changed."
            >
                <DkimText auth={auth} />
            </AuthCard>
            <AuthCard
                title={<abbr title="Domain-based Message Authentication, Reporting & Conformance">DMARC</abbr>}
                verdict={auth.dmarc.verdict}
                recorded={recorded.auth.dmarc}
                conflict={conflicted('DMARC')}
                now={nowState(now?.dmarc, 'the DNS lookup failed')}
                help="DMARC passes when SPF or DKIM passed for a domain matching the From address. The From domain's policy says what receivers should do when it fails: none, quarantine (spam folder) or reject."
            >
                <DmarcText auth={auth} />
            </AuthCard>
        </>
    );
    const notes = (
        <>
            {conflicts.length > 0 && (
                <Alert variant={conflicts.some((c) => c.strong) ? 'danger' : 'warning'} className="mb-0 py-2">
                    <strong>Recorded results don't match the live checks</strong>
                    <ul className="mb-0 mt-1 ps-3">
                        {conflicts.map((c) => (
                            <li key={c.text}>{c.short}</li>
                        ))}
                    </ul>
                    <div className="small mt-1">
                        {conflicts.some((c) => c.strong)
                            ? "Recorded by a server along the way whose results this page can't verify (ARC or forwarded headers): treat the pass as unproven."
                            : 'Likely cause: DNS records or keys changed since it was sent.'}
                    </div>
                </Alert>
            )}
            {viaArc && (
                <p className="small text-body-secondary mt-2 mb-0">
                    <i className="bi bi-info-circle me-1" />
                    Some results come from the ARC record of <strong>{viaArc.server ?? 'an earlier server'}</strong>: checks it made before passing the message on (forwarding, a gateway or a mailing list). They're as trustworthy as that server.
                </p>
            )}
        </>
    );

    return (
        <section className="frame-section">
            {verdict && (
                <div className="cells-head">
                    <AuthVerdict analysis={recorded} live={live} />
                    {/* What the live checks here and in the sections below were run against. */}
                    {data && <LiveNote live={data} />}
                </div>
            )}
            <div className="cell-row">{cards}</div>
            {(conflicts.length > 0 || viaArc || footer) && (
                <div className="cells-foot">
                    {notes}
                    {footer}
                </div>
            )}
        </section>
    );
}

type Auth = Analysis['auth'];

const Domain = ({ d }: { d: string | null }) => (d ? <DomainLink domain={d} /> : <Muted>unknown</Muted>);

/**
 * A check's findings as short points, each marked good, bad, a warning or
 * neutral, so the card reads at a glance; `label` points are plain facts.
 */
type Point = { tone: 'good' | 'bad' | 'warn' | 'muted'; text: ReactNode } | { label: string; text: ReactNode };

const POINT_ICON = { good: 'bi-check-circle-fill text-success', bad: 'bi-x-circle-fill text-danger', warn: 'bi-exclamation-triangle-fill text-warning', muted: 'bi-dash-circle text-body-secondary' };

function Points({ items }: { items: (Point | null | false)[] }) {
    return (
        <ul className="auth-points">
            {items.filter((p): p is Point => !!p).map((p, i) =>
                'label' in p ? (
                    <li key={i}>
                        <span className="auth-point-label">{p.label}</span>
                        <span>{p.text}</span>
                    </li>
                ) : (
                    <li key={i}>
                        <i className={`bi ${POINT_ICON[p.tone]}`} />
                        <span>{p.text}</span>
                    </li>
                ),
            )}
        </ul>
    );
}

/** Whether a passing check vouches for the From address. */
const matchPoint = (ok: boolean, from: string | null): Point | null => (!from ? null : ok ? { tone: 'good', text: 'Matches the From domain' } : { tone: 'warn', text: <>Not the From domain ({from})</> });

const Domains = ({ ds }: { ds: string[] }) => (
    <>
        {ds.map((d, i) => (
            <span key={d}>
                {i > 0 && ', '}
                <DomainLink domain={d} />
            </span>
        ))}
    </>
);

function SpfText({ auth }: { auth: Auth }) {
    const { verdict, domain, ip, aligned } = auth.spf;
    const server = ip ? <code>{ip}</code> : 'Sending server';
    const domainPoint: Point = { label: 'Domain', text: <Domain d={domain} /> };
    switch (verdict) {
        case 'pass':
            return <Points items={[domainPoint, { tone: 'good', text: <>{server} allowed to send</> }, matchPoint(aligned, auth.fromDomain)]} />;
        case 'fail':
            return <Points items={[domainPoint, { tone: 'bad', text: <>{server} not allowed to send</> }]} />;
        case 'softfail':
            return <Points items={[domainPoint, { tone: 'warn', text: <>{server} probably not allowed (soft fail)</> }]} />;
        case 'neutral':
            return <Points items={[domainPoint, { tone: 'muted', text: <>No claim about {server}</> }]} />;
        case 'none':
            return <Points items={[domainPoint, { tone: 'muted', text: 'No SPF record' }]} />;
        case 'error':
            return <Points items={[domainPoint, { tone: 'warn', text: 'Check errored: broken record or DNS problem' }]} />;
        default:
            return <Points items={[domain ? domainPoint : null, { tone: 'muted', text: 'Not checked' }]} />;
    }
}

function DkimText({ auth }: { auth: Auth }) {
    const { verdict, domains, failed, aligned } = auth.dkimVerdict;
    const signedBy: Point | null = domains.length ? { label: 'Signed by', text: <Domains ds={domains} /> } : null;
    const otherFailed: Point | null = failed.length ? { tone: 'warn', text: <>Signature by <Domains ds={failed} /> didn't verify</> } : null;
    switch (verdict) {
        case 'pass':
            return <Points items={[signedBy, { tone: 'good', text: 'Content unchanged' }, matchPoint(aligned, auth.fromDomain), otherFailed]} />;
        case 'fail':
            return <Points items={[failed.length ? { label: 'Signed by', text: <Domains ds={failed} /> } : signedBy, { tone: 'bad', text: 'Signature invalid: changed or forged' }]} />;
        case 'none':
            return <Points items={[{ tone: 'muted', text: 'Not signed' }]} />;
        case 'neutral':
            return <Points items={[signedBy, { tone: 'good', text: 'Signature valid' }, { tone: 'warn', text: 'Body changed since signing' }]} />;
        case 'unknown':
            return <Points items={[signedBy, { tone: 'muted', text: 'Not checked' }]} />;
        default:
            return <Points items={[signedBy, { tone: 'warn', text: <>Couldn't check ({verdict})</> }]} />;
    }
}

function DmarcText({ auth }: { auth: Auth }) {
    const { verdict, policy } = auth.dmarc;
    const domainPoint: Point = { label: 'Domain', text: <Domain d={auth.fromDomain} /> };
    const policyPoint: Point | null = policy ? { label: 'Policy', text: policy } : null;
    switch (verdict) {
        case 'pass':
            return <Points items={[domainPoint, { tone: 'good', text: 'SPF or DKIM matches the From domain' }, policyPoint]} />;
        case 'fail':
            return <Points items={[domainPoint, { tone: 'bad', text: 'Neither SPF nor DKIM matches the From domain' }, policyPoint]} />;
        case 'none':
            return <Points items={[domainPoint, { tone: 'muted', text: 'No DMARC policy' }]} />;
        case 'unknown':
            return <Points items={[domainPoint, { tone: 'muted', text: 'Not checked' }]} />;
        default:
            return <Points items={[domainPoint, { tone: 'warn', text: <>Ended with "{verdict}"</> }, policyPoint]} />;
    }
}

function authHeadline({ auth }: Analysis, conflicts: AuthConflict[] = []): { variant: string; icon: string; title: string; text: string; short: string } {
    const domain = auth.fromDomain ?? 'the From domain';
    // A recorded pass that doesn't hold up can't be the headline.
    if (auth.dmarc.verdict === 'pass' && conflicts.some((c) => c.strong)) {
        return { variant: 'danger', icon: 'bi-shield-exclamation', title: 'Unproven.', text: `The headers claim this passed DMARC for ${domain}, but the claim doesn't hold up when checked now (see below). Treat the From address as possibly forged.`, short: "Claims a DMARC pass that doesn't hold up now" };
    }
    const policy = auth.dmarc.policy ? ` Its published policy is "${auth.dmarc.policy}".` : '';
    if (auth.dmarc.verdict === 'pass') {
        return { variant: 'success', icon: 'bi-patch-check-fill', title: 'Verified.', text: `This message really comes from ${domain}: it passed DMARC, so the From domain wasn't forged. (A hacked account at ${domain} would still pass.)`, short: 'DMARC passed' };
    }
    if (auth.dmarc.verdict === 'fail') {
        return { variant: 'danger', icon: 'bi-x-octagon-fill', title: 'Failed.', text: `This message could not be verified as coming from ${domain}. Treat the From address as forged.${policy}`, short: `DMARC failed${auth.dmarc.policy ? ` (policy: ${auth.dmarc.policy})` : ''}` };
    }
    if (auth.spf.aligned || auth.dkimVerdict.aligned) {
        const how = [auth.spf.aligned ? 'SPF' : null, auth.dkimVerdict.aligned ? 'DKIM' : null].filter(Boolean).join(' and ');
        return { variant: 'info', icon: 'bi-check-circle-fill', title: 'Probably genuine.', text: `${how} passed for ${domain}, though no DMARC result was recorded.`, short: `${how} passed, no DMARC` };
    }
    if (auth.spf.verdict === 'unknown' && auth.dkimVerdict.verdict !== 'pass' && auth.dkimVerdict.verdict !== 'fail' && auth.dmarc.verdict === 'unknown') {
        return { variant: 'secondary', icon: 'bi-question-circle-fill', title: 'Not checked.', text: `No server recorded SPF, DKIM or DMARC results, so nothing proves this came from ${domain}.`, short: 'No SPF, DKIM or DMARC results' };
    }
    return { variant: 'warning', icon: 'bi-exclamation-triangle-fill', title: 'Not verified.', text: `The checks that passed were for other domains, not ${domain}. The From address could be forged.`, short: 'Passed only for other domains' };
}

type LiveState = { status: 'pending' } | { status: 'failed'; why: string } | { status: 'done'; verdict: Verdict };

/**
 * One check: the verdict that counts (the email's own, else the live one) and
 * its explanation, then both sources side by side so it's clear which is which.
 */
function AuthCard({ title, verdict, recorded, conflict, now, help, children }: { title: ReactNode; verdict: Verdict; recorded: { verdict: Verdict; source: VerdictSource | null }; conflict: boolean; now: LiveState; help: string; children: ReactNode }) {
    const inEmail = recorded.verdict !== 'unknown';
    return (
        <div className="cell cell--third">
            <h3>
                {title} <VerdictBadge verdict={verdict} className="ms-1 align-middle fs-6" /> <HelpButton>{help}</HelpButton>
            </h3>
            <div>
                {children}
                <dl className="auth-sources">
                    <dt>In the email</dt>
                    <dd>
                        {inEmail ? (
                            <>
                                <VerdictWord verdict={recorded.verdict} /> <span className="text-body-secondary">by {sourceLabel(recorded.source)}</span>
                                {conflict && (
                                    <div className="text-danger">
                                        <i className="bi bi-exclamation-triangle-fill me-1" />
                                        Doesn't hold up (see below)
                                    </div>
                                )}
                            </>
                        ) : (
                            <Muted>Not recorded</Muted>
                        )}
                    </dd>
                    <dt>Live check</dt>
                    <dd>
                        {now.status === 'pending' ? (
                            <Muted>Checking…</Muted>
                        ) : now.status === 'failed' ? (
                            <Muted>Couldn't run: {now.why}</Muted>
                        ) : (
                            <>
                                <VerdictWord verdict={now.verdict} />
                                {!inEmail && <span className="text-body-secondary"> (shown above)</span>}
                            </>
                        )}
                    </dd>
                </dl>
            </div>
        </div>
    );
}

const VERDICT_TONE: Partial<Record<Verdict, string>> = { pass: 'text-success', fail: 'text-danger', softfail: 'text-warning', error: 'text-warning' };

function VerdictWord({ verdict }: { verdict: Verdict }) {
    return <span className={VERDICT_TONE[verdict] ?? ''}>{VERDICT_BADGE[verdict].label}</span>;
}

function HeaderBlock({ explained, title }: { explained: ExplainedHeader | undefined; title: string }) {
    if (!explained) return null;
    return (
        <div className="header-block">
            <h3 className="h6">{title}</h3>
            {explained.summary && <p className="mb-2">{explained.summary}</p>}
            <FactList facts={explained.facts} labelCols={3} />
            <details>
                <summary className="small text-body-secondary">Raw header</summary>
                <CodeBlock copy>{explained.field.raw}</CodeBlock>
            </details>
        </div>
    );
}

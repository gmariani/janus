import type { ReactNode } from 'react';
import { Alert } from 'react-bootstrap';
import type { Analysis } from '../lib/analyze';
import { aligned, sourceLabel, verdictOf, type AuthResult } from '../lib/auth';
import type { ExplainedHeader, Fact, Tone } from '../lib/explain';
import { dkimTagFacts } from '../lib/explain/authParts';
import { formatLocal } from '../lib/format';
import { mailFromDomain, type LiveAuth, type LiveDkim } from '../lib/liveAuth';
import type { DmarcCheck, SpfNode, SpfResult } from '../types';
import { FactList, TONE_CLASS } from './facts';
import { DomainLink, IpLabel } from './links';
import { CodeBlock, HelpButton, Muted, SectionTitle } from './ui';

// ------------------------------------------------------------ Shared bits

const ICON: Record<Tone, string> = {
    good: 'bi-check-circle-fill',
    bad: 'bi-x-circle-fill',
    warn: 'bi-exclamation-triangle-fill',
    info: 'bi-info-circle-fill',
    muted: 'bi-dash-circle',
};

/** One finding, mail-tester style: an icon and a short result. */
function Status({ tone, children }: { tone: Tone; children: ReactNode }) {
    return (
        <div className={`check-status ${TONE_CLASS[tone]}`}>
            <i className={`bi ${ICON[tone]}`} />
            <div className="check-status-text">{children}</div>
        </div>
    );
}

function Recorded({ result, source }: { result: AuthResult | null; source: string | null }) {
    if (!result) return <Muted>Not recorded</Muted>;
    const v = verdictOf(result.result);
    return (
        <span className={v === 'pass' ? 'text-success' : v === 'fail' ? 'text-danger' : 'text-warning'}>
            {result.result}
            {source && <span className="text-body-secondary"> by {source}</span>}
        </span>
    );
}

/** header.i is "@example.com" or "user@example.com", or (Zoho) a bare "example.com". */
function identityIs(identity: string | undefined, domain: string): boolean {
    const i = (identity ?? '').toLowerCase();
    return i === domain || i.endsWith(`@${domain}`);
}

/** The receiving server's own result for a method (and, for DKIM, a domain). */
function recorded(analysis: Analysis, method: string, domain?: string | null): { result: AuthResult | null; source: string | null } {
    const sources = [
        ...analysis.auth.results.map((r) => ({ results: r.results, label: r.authservId || 'the receiving server' })),
        ...analysis.auth.arc.filter((s) => s.results).sort((a, b) => b.instance - a.instance).map((s) => ({ results: s.results!.results, label: sourceLabel({ server: s.results!.authservId || null, arc: s.instance, original: false }) })),
    ];
    for (const { results, label } of sources) {
        const found = results.find((r) => r.method === method && (!domain || (r.props['header.d'] ?? '').toLowerCase() === domain || identityIs(r.props['header.i'], domain)));
        if (found) return { result: found, source: label };
    }
    if (method === 'spf' && analysis.auth.receivedSpf[0]) {
        const spf = analysis.auth.receivedSpf[0];
        const receiver = spf.props.receiver && !/^<?unknown>?$/i.test(spf.props.receiver) ? spf.props.receiver : null;
        return { result: { method: 'spf', result: spf.result, reason: null, comment: spf.comment, props: spf.props, raw: '' }, source: receiver ?? 'the receiving server (Received-SPF)' };
    }
    return { result: null, source: null };
}

export function LiveNote({ live }: { live: LiveAuth }) {
    return (
        <p className="small text-body-secondary mt-2 mb-0">
            <i className="bi bi-broadcast me-1" />
            Checked live against today's DNS ({formatLocal(Date.parse(live.checks.checkedAt))}){' '}
            <HelpButton>For an older message, records and keys may have changed since it was sent; the receiving server's own results show what it saw on arrival.</HelpButton>
        </p>
    );
}

/** Record tags (p=none, rua=), policy names and domain names in italics, so they read as terms, not prose. */
const TERM = /([a-z]{1,5}=[\w%.-]*|\b(?:quarantine|reject)\b|\b[\w-]+(?:\.[\w-]+)+\b)/g;

function Terms({ text }: { text: string }) {
    return <>{text.split(TERM).map((part, i) => (i % 2 ? <em key={i}>{part}</em> : part))}</>;
}

// ------------------------------------------------------------------- SPF

const SPF_TONE: Record<SpfResult, Tone> = { pass: 'good', fail: 'bad', softfail: 'warn', neutral: 'warn', none: 'warn', temperror: 'warn', permerror: 'bad' };

export function SpfSection({ analysis, live }: { analysis: Analysis; live: LiveAuth }) {
    const spf = live.checks.spf;
    const ip = live.query.ip;
    const domain = mailFromDomain(live.query);
    const server = ip ? <IpLabel ip={ip} showPlace /> : <>the sending server</>;
    const receiver = recorded(analysis, 'spf');

    let headline: ReactNode;
    if (!spf) {
        headline = (
            <Status tone="muted">
                Can't check: {ip ? 'no envelope sender or HELO name' : 'no public sending IP in the headers'}
            </Status>
        );
    } else {
        const d = <DomainLink domain={spf.domain} />;
        const text: Record<SpfResult, ReactNode> = {
            pass: <>{server} allowed to send for {d}</>,
            fail: <>{server} not allowed to send for {d}</>,
            softfail: <>{server} not listed for {d} (soft fail)</>,
            neutral: <>{d} makes no claim about {server}</>,
            none: <>No SPF record for {d}</>,
            temperror: <>Temporary DNS error checking {d}</>,
            permerror: <>Broken SPF record for {d}: {spf.explanation}</>,
        };
        headline = <Status tone={SPF_TONE[spf.result]}>{text[spf.result]}</Status>;
    }

    const changed = spf && receiver.result && verdictOf(receiver.result.result) !== verdictOf(spf.result);
    return (
        <>
            <SectionTitle>
                <abbr title="Sender Policy Framework">SPF</abbr>{' '}
                <HelpButton>The domain in the envelope sender (MAIL FROM, shown as Return-Path) publishes a list of servers allowed to send for it. This checks the IP of the server that handed the message to the recipient's provider against that list.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                {headline}
                <FactList
                    labelCols={3}
                    facts={[
                        ...(live.query.mailFrom ? [{ label: 'Envelope sender', value: live.query.mailFrom, kind: 'email' as const, hint: 'SPF checks the domain of this address, not the From address.' }] : []),
                        ...(domain ? [{ label: 'Domain checked', value: domain, kind: 'domain' as const }] : []),
                        ...(ip ? [{ label: 'Sending server IP', value: ip, kind: 'ip' as const, hint: 'The last server before your provider took over: the one that connected to it.' }] : []),
                        ...(live.query.helo ? [{ label: 'HELO name', value: live.query.helo, kind: 'domain' as const }] : []),
                    ]}
                />
                <dl className="row facts mb-0">
                    {spf && (
                        <>
                            <dt className="col-sm-3">DNS lookups</dt>
                            <dd className={`col-sm-9 ${spf.lookups >= spf.lookupLimit - 1 ? 'text-warning' : ''}`}>
                                {spf.lookups} of {spf.lookupLimit} allowed
                                {spf.lookups >= spf.lookupLimit - 1 && ': near the limit'}
                            </dd>
                        </>
                    )}
                    <dt className="col-sm-3">In the email</dt>
                    <dd className="col-sm-9">
                        <Recorded {...receiver} />
                    </dd>
                </dl>
                {changed && (
                    <Alert variant="secondary" className="py-2 small mt-2">
                        On arrival: <strong>{receiver.result?.result}</strong>. Now: <strong>{spf?.result}</strong>. The record or the server's IP likely changed.
                    </Alert>
                )}
                {spf && (
                    <details className="mt-2" open={spf.result !== 'pass'}>
                        <summary>Evaluation</summary>
                        <SpfTrace node={spf.trace} />
                    </details>
                )}
                {spf?.trace.record && (
                    <details>
                        <summary className="small text-body-secondary">Raw SPF record</summary>
                        <CodeBlock copy>{spf.trace.record}</CodeBlock>
                    </details>
                )}
            </div>
        </>
    );
}

function SpfTrace({ node }: { node: SpfNode }) {
    return (
        <div className="spf-trace">
            <div className="small text-body-secondary">
                <DomainLink domain={node.domain} /> {node.record ? <code>{node.record}</code> : <em>no SPF record</em>} → <strong>{node.result}</strong>
            </div>
            <ul>
                {node.terms.map((term, i) => (
                    <li key={i} className={term.matched ? 'spf-term-match' : term.matched === false ? '' : 'text-body-secondary'}>
                        <i className={`bi ${term.matched ? 'bi-check-circle-fill text-success' : term.matched === false ? 'bi-dash-circle' : 'bi-circle'} me-1`} />
                        <code>{term.raw}</code>
                        <span className="small ms-2">
                            {term.matched ? `matched → ${term.qualifier}` : term.matched === false ? 'no match' : term.kind === 'modifier' ? '' : 'not reached'}
                            {term.detail && <span className="text-body-secondary"> — {term.detail}</span>}
                        </span>
                        {term.child && <SpfTrace node={term.child} />}
                    </li>
                ))}
            </ul>
            {node.redirect && <SpfTrace node={node.redirect} />}
            {node.error && node.result !== 'pass' && <div className="small text-warning">{node.error}</div>}
        </div>
    );
}

// ------------------------------------------------------------------ DKIM

export function DkimSection({ analysis, live, explained }: { analysis: Analysis; live: LiveAuth; explained: (field: LiveDkim['signature']['header']) => ExplainedHeader | undefined }) {
    return (
        <>
            <SectionTitle>
                <abbr title="DomainKeys Identified Mail">DKIM</abbr>{' '}
                <HelpButton>The signing domain publishes a public key in DNS. The signature in the email must verify with that key: that proves the domain signed it, and the body hash proves the content wasn't changed. The check is done here in your browser.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                {live.dkim.length ? (
                    live.dkim.map((d, i) => <DkimSignatureCheck key={i} analysis={analysis} item={d} explained={explained(d.signature.header)} />)
                ) : (
                    <Status tone="warn">Not signed</Status>
                )}
            </div>
        </>
    );
}

function DkimSignatureCheck({ analysis, item, explained }: { analysis: Analysis; item: LiveDkim; explained: ExplainedHeader | undefined }) {
    const { signature, key, verification } = item;
    const domain = signature.domain;
    const receiver = recorded(analysis, 'dkim', domain);
    const receiverPassed = receiver.result && verdictOf(receiver.result.result) === 'pass';
    const from = analysis.auth.fromDomain;

    const t = signature.tags;
    const note = explained?.facts.find((f) => f.label === 'Note');

    return (
        <div className="dkim-check">
            <h3 className="h5">
                <DomainLink domain={domain} /> <Muted>· selector {signature.selector}</Muted>
            </h3>
            <h4 className="group-heading mt-3">Signature in the email</h4>
            <FactList facts={dkimTagFacts(t)} labelCols={3} />
            {note && <p className="small text-warning mt-2 mb-0">{note.value}</p>}
            <h4 className="group-heading mt-3">Public key in DNS</h4>
            {key?.found ? (
                <dl className="row facts mb-0">
                    <dt className="col-sm-3">Location</dt>
                    <dd className="col-sm-9 text-break"><code>{key.host}</code></dd>
                    <dt className="col-sm-3">Key</dt>
                    <dd className="col-sm-9">
                        {(key.keyType ?? 'rsa').toUpperCase()} {key.keyBits ? `${key.keyBits}-bit` : ''}
                        {key.weak && <div className="small text-danger">Too short: may be rejected</div>}
                        {key.keyType === 'rsa' && key.keyBits === 1024 && <div className="small text-warning">2048 bits recommended</div>}
                    </dd>
                    {(key.testing || key.strict) && (
                        <>
                            <dt className="col-sm-3">Flags</dt>
                            <dd className="col-sm-9">
                                {key.testing && <div className="text-warning">t=y: testing mode</div>}
                                {key.strict && <div>t=s: strict identity</div>}
                            </dd>
                        </>
                    )}
                    {key.hashes && (
                        <>
                            <dt className="col-sm-3">Allowed hashes</dt>
                            <dd className="col-sm-9">{key.hashes}</dd>
                        </>
                    )}
                    <dt className="col-sm-3">Record</dt>
                    <dd className="col-sm-9">
                        <details>
                            <summary className="small">Show</summary>
                            <CodeBlock copy>{key.record ?? ''}</CodeBlock>
                        </details>
                    </dd>
                </dl>
            ) : (
                <Muted>{key?.error ?? 'Not looked up.'}</Muted>
            )}
            <h4 className="group-heading mt-3">Verification</h4>
            {/* The outcome, once, at the end of each signature: problems with the key first, then what was checked. */}
            <ul className="check-list">
                {!key?.found && (
                    <li className="text-danger">
                        <i className="bi bi-x-circle-fill me-1" />
                        No public key at <code>{key?.host ?? `${signature.selector}._domainkey.${domain}`}</code>
                    </li>
                )}
                {key?.revoked && (
                    <li className="text-danger">
                        <i className="bi bi-x-circle-fill me-1" />
                        Key revoked (empty <em>p=</em>)
                    </li>
                )}
                <li className={verification?.bodyHashOk ? 'text-success' : verification?.bodyHashOk === false ? 'text-warning' : 'text-body-secondary'}>
                    <i className={`bi ${verification?.bodyHashOk ? 'bi-check-circle-fill' : verification?.bodyHashOk === false ? 'bi-x-circle-fill' : 'bi-dash-circle'} me-1`} />
                    {verification?.bodyHashOk ? 'Body unchanged' : verification?.bodyHashOk === false ? 'Body changed after signing' : 'Body not checked'}
                    {verification?.bodyHashOk === false && verification.signatureOk && (
                        <div className="small text-body-secondary ms-4">{receiverPassed ? 'Passed on arrival, so likely changed after delivery (copied, exported)' : 'Changed after signing: forwarder, list footer or tampering'}</div>
                    )}
                    {verification?.bodyNote && <div className="small text-body-secondary ms-4">{verification.bodyNote}</div>}
                    {verification?.bodyHashOk === false && (
                        <dl className="row facts small mb-0 ms-3">
                            <dt className="col-sm-3">Signed (bh=)</dt>
                            <dd className="col-sm-9 font-monospace text-break">{t.bh}</dd>
                            <dt className="col-sm-3">This copy</dt>
                            <dd className="col-sm-9 font-monospace text-break">{verification.computedBodyHash}</dd>
                        </dl>
                    )}
                </li>
                <li className={verification?.signatureOk ? 'text-success' : verification?.signatureOk === false ? 'text-danger' : 'text-body-secondary'}>
                    <i className={`bi ${verification?.signatureOk ? 'bi-check-circle-fill' : verification?.signatureOk === false ? 'bi-x-circle-fill' : 'bi-dash-circle'} me-1`} />
                    {verification?.signatureOk ? 'Signature verifies' : verification?.signatureOk === false ? "Signature doesn't verify" : 'Signature not checked'}
                    {verification?.signatureOk === false && <div className="small text-body-secondary ms-4">{verification.error ?? 'Headers changed, key rotated or forged'}</div>}
                </li>
                {from && (
                    <li className={aligned(domain, from) ? 'text-success' : 'text-body-secondary'}>
                        <i className={`bi ${aligned(domain, from) ? 'bi-check-circle-fill' : 'bi-dash-circle'} me-1`} />
                        {aligned(domain, from) ? 'Matches the From domain: counts for DMARC' : `Not the From domain (${from}): doesn't count for DMARC`}
                    </li>
                )}
                <li>
                    In the email: <Recorded {...receiver} />
                </li>
            </ul>
            {explained && (
                <details>
                    <summary className="small text-body-secondary">Raw signature header</summary>
                    <CodeBlock copy>{explained.field.raw}</CodeBlock>
                </details>
            )}
        </div>
    );
}

// ----------------------------------------------------------------- DMARC

const DMARC_POLICY: Record<string, string> = { none: 'None (monitor only)', quarantine: 'Quarantine (spam folder)', reject: 'Reject' };
const ALIGNMENT: Record<string, string> = { s: 'Strict', r: 'Relaxed' };

/** [name, friendly value (undefined: show as written), explanation] for each DMARC record tag. */
const DMARC_TAGS: Record<string, [string, (v: string) => string | undefined, string]> = {
    v: ['Version', () => undefined, 'Always DMARC1.'],
    p: ['Policy', (v) => DMARC_POLICY[v.toLowerCase()], 'What receivers should do with mail that fails DMARC.'],
    sp: ['Subdomain Policy', (v) => DMARC_POLICY[v.toLowerCase()], 'The same, for subdomains.'],
    np: ['Non-existent Subdomain Policy', (v) => DMARC_POLICY[v.toLowerCase()], "The same, for subdomains that don't exist."],
    pct: ['Percentage', (v) => `${v}% of failing mail`, 'The share of failing mail the policy applies to.'],
    adkim: ['DKIM Alignment', (v) => ALIGNMENT[v.toLowerCase()], 'Strict: the signing domain must equal the From domain exactly. Relaxed: subdomains of the same organization count.'],
    aspf: ['SPF Alignment', (v) => ALIGNMENT[v.toLowerCase()], 'Strict: the envelope domain must equal the From domain exactly. Relaxed: subdomains of the same organization count.'],
    rua: ['Aggregate Reports', () => undefined, 'Where receivers send daily aggregate reports: who sent mail as this domain, and whether it passed.'],
    ruf: ['Failure Reports', () => undefined, 'Where receivers send reports on individual failing messages (few receivers send them).'],
    fo: ['Failure Reporting Options', (v) => ({ '0': 'When SPF and DKIM both fail', '1': 'When either fails', d: 'When DKIM fails', s: 'When SPF fails' } as Record<string, string>)[v], 'When to send failure reports.'],
    rf: ['Report Format', () => undefined, 'The format of failure reports.'],
    ri: ['Report Interval', (v) => (/^\d+$/.test(v) ? `Every ${Math.round(parseInt(v, 10) / 3600)} hours` : undefined), 'The requested interval between aggregate reports.'],
    t: ['Testing', (v) => (v.toLowerCase() === 'y' ? 'Yes' : 'No'), 'In testing mode receivers apply a weaker policy.'],
};

/** The DMARC record's tags, one "Name (tag)" row each, like every other header breakdown. */
function dmarcTagFacts(dmarc: DmarcCheck): Fact[] {
    const facts: Fact[] = [];
    for (const [tag, raw] of Object.entries(dmarc.tags)) {
        const known = DMARC_TAGS[tag];
        if (!known) {
            facts.push({ label: tag, value: raw, mono: true, tone: 'muted', hint: 'Not a standard tag.' });
            continue;
        }
        const [name, decode, hint] = known;
        const value = decode(raw);
        facts.push({ label: `${name} (${tag})`, value: value ?? raw, raw: value ? raw : undefined, hint, tone: tag === 'p' && raw.toLowerCase() === 'none' ? 'warn' : undefined });
        if (tag === 'rua' || tag === 'ruf') {
            for (const r of dmarc.reports.filter((x) => x.tag === tag && x.external)) {
                facts.push({ label: 'Authorized', value: r.authorized ? `Yes, by ${r.domain}` : `No: ${r.domain} hasn't authorized these reports`, tone: r.authorized ? 'good' : 'warn', sub: true, hint: 'A domain receiving reports for another domain must publish a record allowing it.' });
            }
        }
    }
    return facts;
}

export function DmarcSection({ analysis, live }: { analysis: Analysis; live: LiveAuth }) {
    const dmarc = live.checks.dmarc;
    const receiver = recorded(analysis, 'dmarc');
    const from = analysis.auth.fromDomain;
    if (!dmarc) return null;
    const p = (dmarc.tags.p ?? '').toLowerCase();

    return (
        <>
            <SectionTitle>
                <abbr title="Domain-based Message Authentication, Reporting & Conformance">DMARC</abbr>{' '}
                <HelpButton>The From domain's DMARC record says how strictly to check it: a message passes when SPF or DKIM passed for a domain matching the From address. The policy says what receivers should do with mail that fails, and where to send reports.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                {dmarc.lookupFailed ? (
                    <Status tone="muted">{dmarc.errors[0]}</Status>
                ) : !dmarc.found ? (
                    <Status tone="bad">{dmarc.errors[0]}</Status>
                ) : (
                    <>
                        {/* Icons only for problems; what the record says is plain text. */}
                        {!dmarc.valid && <Status tone="bad">Invalid record: ignored by receivers</Status>}
                        {dmarc.errors.map((e) => (
                            <Status key={e} tone="bad">
                                {e}
                            </Status>
                        ))}
                        {(p === 'reject' || p === 'quarantine' || dmarc.inherited) && <p className="mb-1">
                            {p === 'reject' || p === 'quarantine' ? (
                                <>
                                    Policy <strong>{p}</strong>: failing mail is {p === 'reject' ? 'refused' : 'sent to spam'}.
                                </>
                            ) : null}{' '}
                            {dmarc.inherited && (
                                <>
                                    {' '}
                                    Inherited from <code>{dmarc.host}</code>.
                                </>
                            )}
                        </p>}
                        {dmarc.warnings.map((w) => (
                            <Status key={w} tone="warn">
                                <Terms text={w} />
                            </Status>
                        ))}
                    </>
                )}

                {dmarc.found && (
                    <div className="mt-3">
                        <FactList facts={dmarcTagFacts(dmarc)} labelCols={3} />
                    </div>
                )}

                <h4 className="group-heading mt-3">
                    Does this message pass? <HelpButton>Worked out live from the SPF and DKIM checks above and this record.</HelpButton>
                </h4>
                <ul className="check-list">
                    <li className={live.dmarc.spfAligned ? 'text-success' : 'text-body-secondary'}>
                        <i className={`bi ${live.dmarc.spfAligned ? 'bi-check-circle-fill' : 'bi-dash-circle'} me-1`} />
                        SPF {live.dmarc.spfAligned ? 'matches From' : live.checks.spf?.result === 'pass' ? `passed for ${live.checks.spf.domain}, not ${from}${live.dmarc.strictSpf ? ' (strict)' : ''}` : "didn't pass"}
                    </li>
                    <li className={live.dmarc.dkimAligned ? 'text-success' : 'text-body-secondary'}>
                        <i className={`bi ${live.dmarc.dkimAligned ? 'bi-check-circle-fill' : 'bi-dash-circle'} me-1`} />
                        DKIM{' '}
                        {live.dmarc.dkimAligned
                            ? 'matches From'
                            : live.dkim.some((d) => d.valid)
                              ? `valid for ${live.dkim.filter((d) => d.valid).map((d) => d.signature.domain).join(', ')}, not ${from}${live.dmarc.strictDkim ? ' (strict)' : ''}`
                              : live.dkim.some((d) => d.verification?.signatureOk)
                                ? 'valid, but the body changed: doesn\'t count'
                                : 'not valid'}
                    </li>
                    <li className={live.dmarc.result === 'pass' ? 'text-success fw-semibold' : live.dmarc.result === 'fail' ? 'text-danger fw-semibold' : 'text-body-secondary'}>
                        Live check: DMARC {dmarc.lookupFailed ? "couldn't be checked" : live.dmarc.result === 'none' ? 'n/a (no record)' : live.dmarc.result}
                        {live.dmarc.result === 'fail' && p && <>, policy <strong>{p}</strong></>}
                    </li>
                    <li>
                        In the email: <Recorded {...receiver} />
                    </li>
                </ul>
                {dmarc.record && (
                    <details>
                        <summary className="small text-body-secondary">Raw DMARC record</summary>
                        <CodeBlock copy>{dmarc.record}</CodeBlock>
                    </details>
                )}
            </div>
        </>
    );
}

// -------------------------------------------------------- Sending server

export function ServerSection({ live }: { live: LiveAuth }) {
    const { reverse, helo, mail } = live.checks;
    const ip = live.query.ip;
    return (
        <>
            <SectionTitle>
                Reverse DNS{' '}
                <HelpButton>Receivers expect a mail server's IP address to have a name (a PTR record) that points back to the same address, and the name it introduced itself with (HELO) to resolve to it. Servers without these are usually junked.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                {ip && (
                    <p className="small text-body-secondary mb-1">
                        Checking <IpLabel ip={ip} showPlace /> <HelpButton>The last server before the recipient's provider took over.</HelpButton>
                    </p>
                )}
                {ip && reverse ? (
                    reverse.confirmed ? (
                        <Status tone="good">
                            <IpLabel ip={ip} /> ↔ <DomainLink domain={reverse.confirmed} /> (forward-confirmed)
                        </Status>
                    ) : reverse.ptr.length ? (
                        <Status tone="warn">
                            <IpLabel ip={ip} /> → <DomainLink domain={reverse.ptr[0]} />, which {reverse.forward[reverse.ptr[0]]?.length ? `points to ${reverse.forward[reverse.ptr[0]].join(', ')}` : "doesn't resolve"}, not back
                        </Status>
                    ) : (
                        <Status tone="bad">
                            <IpLabel ip={ip} /> has no reverse DNS: often junked
                        </Status>
                    )
                ) : (
                    <Status tone="muted">Not checked: no public sending IP</Status>
                )}

                {helo &&
                    (helo.matchesIp ? (
                        <Status tone="good">
                            HELO <DomainLink domain={helo.host} /> matches {ip}
                        </Status>
                    ) : (
                        <Status tone={helo.addresses.length ? 'warn' : 'bad'}>
                            HELO <DomainLink domain={helo.host} /> {helo.addresses.length ? `→ ${helo.addresses.join(', ')}, not ${ip}` : "doesn't resolve"}
                        </Status>
                    ))}

            </div>

            <SectionTitle>
                MX records{' '}
                <HelpButton>The sender's domains (envelope sender and From) should have mail servers (MX records), so replies and bounces can be delivered. Domains that can't receive mail are a common sign of a throwaway sender.</HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                {!Object.keys(mail).length && <Muted>No sender domain to check.</Muted>}
                {Object.entries(mail).map(([domain, info]) =>
                    info.nullMx ? (
                        <Status key={domain} tone="warn">
                            <DomainLink domain={domain} /> accepts no mail (null MX)
                        </Status>
                    ) : info.mx.length ? (
                        // Having mail servers is normal, not a finding: a plain line, no icon.
                        <p key={domain} className="mb-1">
                            <DomainLink domain={domain} />:{' '}
                            {info.mx.map((m, i) => (
                                <span key={m.target}>
                                    {i > 0 && ', '}
                                    <code>
                                        {m.pri} {m.target}
                                    </code>
                                </span>
                            ))}
                        </p>
                    ) : (
                        <Status key={domain} tone="warn">
                            <DomainLink domain={domain} /> has no MX record
                            {info.addresses.length ? ' (falls back to its A record)' : ': can\'t receive mail'}
                        </Status>
                    ),
                )}
            </div>
        </>
    );
}


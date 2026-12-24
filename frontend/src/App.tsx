import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Alert, Button, Nav, Spinner, Tab } from 'react-bootstrap';
import { InputPanel } from './components/InputPanel';
import { LookupContext } from './components/links';
import { Highlighted } from './components/Lookalikes';
import { TopBar } from './components/TopBar';
import { SectionBar } from './components/ui';
import { analyze, type Analysis } from './lib/analyze';
import { handledMessage } from './lib/explain';
import type { LoadedEmail } from './lib/files';
import { findLookalikes } from './lib/lookalike';
import { NotAnEmailError } from './lib/message';
import { buildStops, withResolvedIps } from './lib/stops';
import { AuthTab } from './tabs/AuthTab';
import { ContentTab } from './tabs/ContentTab';
import { HeadersTab } from './tabs/HeadersTab';
import { RawTab } from './tabs/RawTab';
import { RouteTab } from './tabs/RouteTab';
import { SummaryTab } from './tabs/SummaryTab';
import { networkTargets } from './lib/sender';
import { useLiveAuth, useNetworkLookup, useRelayLookup } from './useRelayLookup';

// The pasted source survives a reload of this tab, but never leaves the browser
// and is gone when the tab is closed.
const STORAGE_KEY = 'janus:source';
/** The rest of the LoadedEmail (note, fileName, bodyRebuilt, receivedHeaders, repair), as JSON. */
const META_KEY = 'janus:meta';

function stored(): string {
    try {
        return sessionStorage.getItem(STORAGE_KEY) ?? '';
    } catch {
        return '';
    }
}

function storedMeta(): Omit<LoadedEmail, 'source'> {
    try {
        const meta = JSON.parse(sessionStorage.getItem(META_KEY) ?? '{}');
        return {
            note: typeof meta.note === 'string' ? meta.note : null,
            fileName: typeof meta.fileName === 'string' ? meta.fileName : undefined,
            bodyRebuilt: meta.bodyRebuilt === true,
            receivedHeaders: typeof meta.receivedHeaders === 'string' ? meta.receivedHeaders : undefined,
            repair: meta.repair === true,
        };
    } catch {
        return { note: null };
    }
}

function store(email: LoadedEmail | null) {
    try {
        if (email === null) {
            sessionStorage.removeItem(STORAGE_KEY);
            sessionStorage.removeItem(META_KEY);
        } else if (email.source.length < 2_000_000) {
            sessionStorage.setItem(STORAGE_KEY, email.source);
            sessionStorage.setItem(META_KEY, JSON.stringify({ note: email.note, fileName: email.fileName, bodyRebuilt: email.bodyRebuilt ?? false, receivedHeaders: email.receivedHeaders, repair: email.repair ?? false }));
        }
    } catch {
        // Private mode or storage full: reloading will just start fresh.
    }
}

export function App() {
    const [state, setState] = useState<{ analysis: Analysis; email: LoadedEmail } | null>(null);
    const [error, setError] = useState<string | null>(null);

    const open = (email: LoadedEmail, remember = true) => {
        const { source, bodyRebuilt = false, receivedHeaders, repair = false } = email;
        try {
            const analysis = analyze(source, { bodyRebuilt, receivedHeaders, repair });
            setState({ analysis, email });
            setError(null);
            if (remember) store(email);
            window.scrollTo(0, 0);
        } catch (e) {
            setError(e instanceof NotAnEmailError ? e.message : `Couldn't read that email: ${e instanceof Error ? e.message : String(e)}`);
            if (!(e instanceof NotAnEmailError)) console.error(e);
        }
    };

    // Re-open what was being looked at before a reload.
    useEffect(() => {
        const previous = stored();
        if (previous && window.location.hash) open({ source: previous, ...storedMeta() }, false);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    useEffect(() => {
        document.title = state?.analysis.subject ? `${state.analysis.subject} — .janus` : '.janus';
    }, [state]);

    const reset = () => {
        setState(null);
        setError(null);
        store(null);
        window.history.replaceState(null, '', window.location.pathname);
    };

    return (
        <>
            <TopBar onNew={state ? reset : undefined} />
            {state ? (
                <Results
                    key={`${state.email.repair ? 'repaired:' : ''}${state.email.source}`}
                    analysis={state.analysis}
                    note={state.email.note}
                    fileName={state.email.fileName}
                    onOpen={(source) => open({ source, note: 'An email that was attached to the previous one.', bodyRebuilt: state.analysis.bodyRebuilt })}
                    onRepair={(repair) => open({ ...state.email, repair })}
                />
            ) : ( <InputPanel initial={stored()} error={error} onAnalyze={(email) => open(email)} />
            )}
        </>
    );
}

const TABS = ['summary', 'route', 'auth', 'headers', 'content', 'raw'] as const;
type TabKey = (typeof TABS)[number];

function initialTab(): TabKey {
    const hash = window.location.hash.slice(1);
    return (TABS as readonly string[]).includes(hash) ? (hash as TabKey) : 'summary';
}

function Results({ analysis, note, fileName, onOpen, onRepair }: { analysis: Analysis; note: string | null; fileName?: string; onOpen: (source: string) => void; onRepair: (repair: boolean) => void }) {
    const [tab, setTab] = useState<TabKey>(initialTab);
    const { lookup, retry } = useRelayLookup(analysis.route);
    const networkIps = useMemo(() => networkTargets(analysis), [analysis]);
    const networks = useNetworkLookup(networkIps);
    const [liveRun, setLiveRun] = useState(0);
    const live = useLiveAuth(analysis, liveRun);
    const lookalikes = useMemo(() => findLookalikes(analysis), [analysis]);
    // Mark disguised letters right in the title, where people read them.
    const marked = (text: string) => {
        const found = lookalikes.find((f) => f.shown === text);
        return found ? <Highlighted text={text} odd={found.check.odd} /> : text;
    };
    const stops = useMemo(() => withResolvedIps(buildStops(analysis.route, analysis.handoff), lookup.status === 'ready' ? lookup.data : null), [analysis, lookup]);

    // Keep the active tab in the URL so it survives reloads.
    useEffect(() => {
        const url = new URL(window.location.href);
        url.hash = tab;
        window.history.replaceState(null, '', url);
    }, [tab]);

    // Name the sending side; failing that, anything that handled the message. A client header
    // (e.g. Outlook's Thread-Index) alone doesn't mean the service relayed it.
    const relay = analysis.services.find((s) => s.side === 'sending' && handledMessage(s)) ?? analysis.services.find((s) => s.side !== 'receiving' && handledMessage(s));
    const tabs: { key: TabKey; title: ReactNode }[] = [
        { key: 'summary', title: 'Summary' },
        {
            key: 'route',
           
            title: (
                <>
                    Route
                    {lookup.status === 'loading' && <Spinner animation="border" size="sm" className="ms-2 tab-spinner" aria-label="locating servers" />}
                </>
            ),
        },
        { key: 'auth', title: 'Authentication' },
        { key: 'headers', title: 'Headers' },
        { key: 'content', title: 'Content' },
        { key: 'raw', title: 'Raw' },
    ];

    return (
        <LookupContext.Provider value={lookup}>
            <main className="frame bd-content">
                <SectionBar index="01" title="Email">
                    <span className="privacy-note">
                        <i className="bi bi-shield-lock-fill" /> Read in your browser · never uploaded
                    </span>
                </SectionBar>
                {/* The title block: what the email says it is. The tab menu under it closes the section. */}
                <section>
                    <div className="cell-row">
                        <div className="cell cell--title">
                            <h1 className="display-6 bd-title mb-1 text-break">{analysis.subject ? marked(analysis.subject) : <span className="text-body-secondary">(no subject)</span>}</h1>
                            <p className="text-body-secondary mb-0">
                                {lookalikes.length > 0 && (
                                    <button type="button" className="badge text-bg-danger border-0 me-2" onClick={() => setTab('summary')}>
                                        <i className="bi bi-incognito me-1" />
                                        Disguised letters
                                    </button>
                                )}
                                {analysis.from ? <>From {marked(analysis.from.name ?? analysis.from.address)}</> : 'Unknown sender'}
                                {relay && ` · via ${relay.service.name}`}
                            </p>
                            {fileName && (
                                <p className="small text-body-secondary text-break mt-1 mb-0">
                                    <i className="bi bi-file-earmark me-1" aria-hidden="true" />
                                    <span className="visually-hidden">File: </span>
                                    {fileName}
                                </p>
                            )}
                            {note && (
                                <Alert variant="secondary" className="py-2 mt-3 mb-0">
                                    {note}
                                </Alert>
                            )}
                            <FoldingNotice message={analysis.message} onRepair={onRepair} />
                            {lookup.status === 'error' && tab !== 'route' && (
                                <Alert variant="warning" className="py-2 small mt-3 mb-0">
                                    Couldn't locate the servers: {lookup.error}
                                </Alert>
                            )}
                        </div>
                    </div>
                </section>

                <Tab.Container activeKey={tab} onSelect={(key) => key && setTab(key as TabKey)} mountOnEnter>
                    {/* The switch between views, under the subject. */}
                    <div className="tab-dock frame-section">
                        <Nav variant="pills" className="bar-tabs" role="tablist">
                            {tabs.map(({ key, title }) => (
                                <Nav.Item key={key}>
                                    <Nav.Link eventKey={key}>{title}</Nav.Link>
                                </Nav.Item>
                            ))}
                        </Nav>
                    </div>
                    <Tab.Content className="results">
                        <Tab.Pane eventKey="summary">
                            <SummaryTab analysis={analysis} stops={stops} networks={networks} live={live} lookalikes={lookalikes} onShowTab={(t) => setTab(t as TabKey)} />
                        </Tab.Pane>
                        <Tab.Pane eventKey="route">
                            <RouteTab analysis={analysis} stops={stops} onRetry={retry} />
                        </Tab.Pane>
                        <Tab.Pane eventKey="auth">
                            <AuthTab analysis={analysis} live={live} onRetry={() => setLiveRun((n) => n + 1)} />
                        </Tab.Pane>
                        <Tab.Pane eventKey="headers">
                            <HeadersTab analysis={analysis} />
                        </Tab.Pane>
                        <Tab.Pane eventKey="content">
                            <ContentTab analysis={analysis} onOpenAttached={onOpen} />
                        </Tab.Pane>
                        <Tab.Pane eventKey="raw">
                            <RawTab analysis={analysis} />
                        </Tab.Pane>
                    </Tab.Content>
                </Tab.Container>
            </main>
        </LookupContext.Provider>
    );
}

/**
 * Header lines that lost their indentation (copying from a web page strips it) are left out as
 * received; this offers to read the email again with them joined to the header above.
 */
function FoldingNotice({ message, onRepair }: { message: Analysis['message']; onRepair: (repair: boolean) => void }) {
    const count = message.misfolded;
    if (message.repaired) {
        return (
            <Alert variant="secondary" className="py-2 mt-3 mb-0 d-flex flex-wrap align-items-center gap-2">
                <span className="me-auto">
                    Read in compatibility mode: {count} unindented header line{count === 1 ? ' was' : 's were'} joined to the header above. Some headers may still be split or joined wrongly.
                </span>
                <Button size="sm" variant="outline-secondary" onClick={() => onRepair(false)}>
                    Read as received
                </Button>
            </Alert>
        );
    }
    if (count === 0) return null;
    return (
        <Alert variant="warning" className="py-2 mt-3 mb-0 d-flex flex-wrap align-items-center gap-2">
            <span className="me-auto">
                {count} line{count === 1 ? '' : 's'} in the headers {count === 1 ? "isn't" : "aren't"} indented, so some headers are cut short or split. Long headers continue on lines that start with a space;
                copying from a web page often removes it. Saving the original as an .eml file avoids this.
            </span>
            <Button size="sm" variant="warning" onClick={() => onRepair(true)}>
                Read in compatibility mode
            </Button>
        </Alert>
    );
}

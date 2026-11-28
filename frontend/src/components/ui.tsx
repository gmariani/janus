import { useMemo, useState, type ReactElement, type ReactNode } from 'react';
import { Alert, Button, OverlayTrigger, Popover, Spinner, Tooltip } from 'react-bootstrap';
import type { AsyncState } from '../types';
import { tokenizeHtml } from '../lib/highlight';

/**
 * Renders server data once it arrives. Block mode shows a spinner/error
 * panel; inline mode shows a placeholder bar inside a sentence or table cell.
 * Idle (nothing requested) renders nothing.
 */
export function Await<T>({
    state,
    children,
    onRetry,
    inline = false,
    label,
}: {
    state: AsyncState<T>;
    children: (data: T) => ReactNode;
    onRetry?: () => void;
    inline?: boolean;
    label?: string;
}) {
    if (state.status === 'idle') return null;
    if (state.status === 'loading') {
        return inline ? (
            <span className="placeholder-glow" aria-busy="true">
                <span className="placeholder col-6" />
            </span>
        ) : (
            <div className="section-loading" aria-busy="true">
                <Spinner animation="border" size="sm" role="status" /> <span>{label ?? 'Loading'}…</span>
            </div>
        );
    }
    if (state.status === 'error') {
        return inline ? (
            <span className="text-body-secondary" title={state.error}>
                Unavailable
            </span>
        ) : (
            <Alert variant="danger" className="d-flex align-items-center gap-3 my-3">
                <span className="flex-grow-1">{state.error}</span>
                {onRetry && (
                    <Button size="sm" variant="outline-light" onClick={onRetry}>
                        Retry
                    </Button>
                )}
            </Alert>
        );
    }
    return <>{children(state.data)}</>;
}

export function Tip({ label, children }: { label: ReactNode; children: ReactElement }) {
    if (label === null || label === undefined || label === '') return children;
    return (
        <OverlayTrigger placement="top" overlay={<Tooltip className="tip-multiline">{label}</Tooltip>}>
            {children}
        </OverlayTrigger>
    );
}

export function HelpButton({ children }: { children: ReactNode }) {
    return (
        <OverlayTrigger
            trigger="click"
            rootClose
            placement="top"
            overlay={
                <Popover>
                    <Popover.Body>{children}</Popover.Body>
                </Popover>
            }
        >
            <button type="button" className="btn btn-help" aria-label="What is this?">
                <i className="bi bi-question-circle" />
            </button>
        </OverlayTrigger>
    );
}

export function CopyButton({ text }: { text: string }) {
    const [copied, setCopied] = useState(false);
    return (
        <button
            type="button"
            className="btn btn-clipboard"
            title={copied ? 'Copied!' : 'Copy to clipboard'}
            onClick={() => {
                navigator.clipboard.writeText(text).then(() => {
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1200);
                });
            }}
        >
            <i className={`bi ${copied ? 'bi-check2' : 'bi-clipboard'}`} />
        </button>
    );
}

/** A labeled button that copies `text`, saying so for a moment once it has. */
export function CopyTextButton({ text, label }: { text: string; label: string }) {
    const [copied, setCopied] = useState(false);
    return (
        <button
            type="button"
            className="btn btn-outline-light btn-sm"
            onClick={() => {
                navigator.clipboard.writeText(text).then(() => {
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1200);
                });
            }}
        >
            <i className={`bi ${copied ? 'bi-check2' : 'bi-clipboard'} me-2`} />
            {copied ? 'Copied' : label}
        </button>
    );
}

/** Label/value rows in the original page's two-column layout. */
export function Dl({ rows, labelCols = 3 }: { rows: [ReactNode, ReactNode][]; labelCols?: number }) {
    return (
        <dl className="row">
            {rows.map(([label, value], i) => (
                <DlRow key={i} label={label} labelCols={labelCols}>
                    {value}
                </DlRow>
            ))}
        </dl>
    );
}

function DlRow({ label, children, labelCols }: { label: ReactNode; children: ReactNode; labelCols: number }) {
    return (
        <>
            <dt className={`col-sm-${labelCols}`}>{label}</dt>
            <dd className={`col-sm-${12 - labelCols}`}>{children}</dd>
        </>
    );
}

/**
 * A section's header bar, as on a drawing: its number and name on the left,
 * a note or controls on the right, between thin rules.
 */
export function SectionBar({ index, title, children }: { index?: string; title: ReactNode; children?: ReactNode }) {
    return (
        <div className="section-bar">
            <span className="section-title">
                {index && <span className="section-index">{index} /</span>} {title}
            </span>
            {children && <div className="section-aside">{children}</div>}
        </div>
    );
}

/** A section's bar inside a tab, numbered on its own (styles.css counts them), over the `bd-group` that follows it. */
export function SectionTitle({ children }: { children: ReactNode }) {
    return (
        <h2 className="section-bar section-bar--counted">
            <span className="section-title">{children}</span>
        </h2>
    );
}

// Past this size the span count makes the page sluggish, so big sources stay plain.
const HIGHLIGHT_LIMIT = 400_000;

export function CodeBlock({ children, copy, language }: { children: string; copy?: boolean; language?: 'html' }) {
    const highlighted = useMemo(
        () =>
            language === 'html' && children.length <= HIGHLIGHT_LIMIT
                ? tokenizeHtml(children).map((t, i) => (t.kind === 'text' ? t.text : <span key={i} className={`hl-${t.kind}`}>{t.text}</span>))
                : null,
        [children, language],
    );
    return (
        <div className="bd-code-snippet">
            <div className="highlight">
                {copy && (
                    <div className="code-copy">
                        <CopyButton text={children} />
                    </div>
                )}
                <pre>{highlighted ?? children}</pre>
            </div>
        </div>
    );
}

export function Muted({ children }: { children: ReactNode }) {
    return <span className="text-body-secondary">{children}</span>;
}

export function ExternalLink({ href, children }: { href: string | null | undefined; children: ReactNode }) {
    if (!href || !/^https?:\/\//i.test(href)) return <>{children}</>;
    return (
        <a href={href} target="_blank" rel="noopener noreferrer">
            {children}
        </a>
    );
}

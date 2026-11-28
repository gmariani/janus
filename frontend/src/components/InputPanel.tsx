import { useRef, useState, type DragEvent } from 'react';
import { Alert, Button } from 'react-bootstrap';
import { readEmailFile, type LoadedEmail } from '../lib/files';
import sample from '../sample.eml?raw';
import { SectionBar } from './ui';

/**
 * Where an email comes in: pasted, dropped, picked from disk, or the built-in example.
 * Everything is read in the browser.
 */
export function InputPanel({ initial, error, onAnalyze }: { initial: string; error: string | null; onAnalyze: (email: LoadedEmail) => void }) {
    const [text, setText] = useState(initial);
    const [dragging, setDragging] = useState(false);
    const [fileError, setFileError] = useState<string | null>(null);
    const input = useRef<HTMLInputElement>(null);

    const load = async (file: File | undefined) => {
        if (!file) return;
        setFileError(null);
        try {
            onAnalyze(await readEmailFile(file));
        } catch (e) {
            setFileError(e instanceof Error ? e.message : "Couldn't read that file.");
        }
    };

    const drop = (event: DragEvent) => {
        event.preventDefault();
        setDragging(false);
        const file = event.dataTransfer.files[0];
        if (file) return void load(file);
        const dropped = event.dataTransfer.getData('text/plain');
        if (dropped) onAnalyze({ source: dropped, note: null });
    };

    return (
        <main className="frame bd-content">
            <section className="frame-section">
                <SectionBar index="01" title="Paste">
                    <span className="privacy-note">
                        <i className="bi bi-shield-lock-fill" /> Read in your browser · never uploaded
                    </span>
                </SectionBar>
                <div
                    className={`drop-zone frame-pad ${dragging ? 'drop-zone--active' : ''}`}
                    onDragOver={(e) => {
                        e.preventDefault();
                        setDragging(true);
                    }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={drop}
                >
                    <h1 className="display-4 bd-title mb-3">
                        Where did this <em>email</em> come from?
                    </h1>
                    <p className="lead text-body-secondary mb-4">
                        Paste the full source of an email, or drop an <code>.eml</code> or Outlook <code>.msg</code> file. You'll see every server it passed through, whether each link was encrypted, its SPF/DKIM/DMARC results, and what each header means.
                    </p>

                    {(error || fileError) && <Alert variant="warning">{error ?? fileError}</Alert>}

                    <form
                        onSubmit={(e) => {
                            e.preventDefault();
                            if (text.trim()) onAnalyze({ source: text, note: null });
                        }}
                    >
                        <label htmlFor="source" className="visually-hidden">
                            Email source
                        </label>
                        <div className="source-well">
                            <textarea
                                id="source"
                                className="form-control source-input"
                                rows={14}
                                spellCheck={false}
                                autoFocus
                                placeholder={'Received: from mail.example.com (mail.example.com [192.0.2.10])\n\tby mx.example.org with ESMTPS id 4AbCd…\n…\nFrom: Someone <someone@example.com>\nSubject: …'}
                                value={text}
                                onChange={(e) => setText(e.target.value)}
                                onKeyDown={(e) => {
                                    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && text.trim()) onAnalyze({ source: text, note: null });
                                }}
                            />
                        </div>
                        <div className="d-flex flex-wrap gap-2 mt-3 align-items-center">
                            <Button type="submit" variant="primary" disabled={!text.trim()}>
                                <i className="bi bi-search me-1" /> Analyze
                            </Button>
                            <Button variant="outline-light" onClick={() => input.current?.click()}>
                                <i className="bi bi-folder2-open me-1" /> Open file…
                            </Button>
                            <Button variant="link" onClick={() => onAnalyze({ source: sample, note: 'This is a made-up example message.' })}>
                                Try an example
                            </Button>
                        </div>
                        <input ref={input} type="file" accept=".eml,.msg,.txt,.mbox,message/rfc822" hidden onChange={(e) => void load(e.target.files?.[0])} />
                    </form>
                </div>
            </section>

            <section className="frame-section">
                <SectionBar index="02" title="Guide" />
                <div className="frame-pad">
                    <h3 className="h3 mb-4">Getting an email's source</h3>
                    <div className="tile-grid small">
                        <HowTo index="01" title="Gmail" steps="Open the message › ⋮ (More) › Show original › Copy to clipboard, or Download original for an .eml file." />
                        <HowTo index="02" title="Outlook" steps="Desktop: File › Properties › Internet headers, or drag the message out to save a .msg. Web: ⋯ › View › View message source." />
                        <HowTo index="03" title="Apple Mail" steps="View › Message › Raw Source (⌥⌘U), or drag the message to the desktop for an .eml file." />
                        <HowTo index="04" title="Thunderbird" steps="View › Message Source (Ctrl+U), or File › Save As › File for an .eml." />
                    </div>
                </div>
            </section>
        </main>
    );
}

function HowTo({ index, title, steps }: { index: string; title: string; steps: string }) {
    return (
        <div className="tile">
            <div className="tile-head">
                <h4>{title}</h4>
                <span>{index}</span>
            </div>
            <p>{steps}</p>
        </div>
    );
}

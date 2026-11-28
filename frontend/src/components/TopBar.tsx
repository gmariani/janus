import { boot } from '../api';
import mark from '../images/janus-white.svg';

/** The site's bar, as on the other utilities: the mark at the left, then cells divided by thin rules; the main action is a solid block at the right edge. */
export function TopBar({ onNew }: { onNew?: () => void }) {
    return (
        <header className="bp-nav">
            <div className="bp-nav-inner">
                <a
                    href={boot.base}
                    className="bp-nav-brand text-reset"
                    onClick={(e) => {
                        if (onNew) {
                            e.preventDefault();
                            onNew();
                        }
                    }}
                >
                    <span className="brand-mark">
                        <img src={mark} width={24} height={24} alt="" />
                    </span>
                    <span>.janus</span>
                </a>
                <span className="flex-grow-1" />
                {onNew && (
                    <button type="button" className="bp-nav-cell bp-nav-cell--solid" onClick={onNew}>
                        <i className="bi bi-plus-lg me-2" /> Analyze another
                    </button>
                )}
            </div>
        </header>
    );
}

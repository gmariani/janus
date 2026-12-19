import type { Analysis } from '../lib/analyze';
import { parseDate, type ParsedDate } from '../lib/date';
import { formatLocal, secondsToTime } from '../lib/format';
import { groupMail } from '../lib/groups';
import { findHeader } from '../lib/message';
import { TONE_CLASS } from './facts';
import { EmailLink } from './links';
import { HelpButton, Muted, SectionTitle } from './ui';

const when = (date: ParsedDate | null | undefined) => (date ? formatLocal(date.time) : <Muted>Not recorded</Muted>);

/** For mail that came through a group: who wrote to it, the groups it went through, and what doesn't look right. */
export function GroupMailSection({ analysis }: { analysis: Analysis }) {
    const mail = groupMail(analysis);
    if (!mail) return null;
    const headers = analysis.message.headers;
    const kind = mail.google ? 'Google Group' : 'Mailing list';
    const delivered = analysis.route.hops.at(-1)?.date;
    return (
        <>
            <SectionTitle>
                Sent through a group{' '}
                <HelpButton>
                    The sender wrote to a group address, and the group sent a copy to each member. From and To still show the original message, so they don't mention you. Each group leaves its address in an X-BeenThere header, which is where this comes from.
                </HelpButton>
            </SectionTitle>
            <div className="bd-group row">
                <div className="table-responsive">
                    <table className="table table-dark table-striped records mb-0">
                        <thead>
                            <tr>
                                <th>Address</th>
                                <th>What it did</th>
                                <th>When (your time)</th>
                            </tr>
                        </thead>
                        <tbody>
                            {mail.author && (
                                <tr>
                                    <td className="text-break">
                                        <EmailLink address={mail.author} />
                                    </td>
                                    <td>Wrote to {mail.steps[0].address}</td>
                                    <td>{when(parseDate(findHeader(headers, 'date')?.value))}</td>
                                </tr>
                            )}
                            {mail.steps.map(({ address, receivedAt, passedOnAt }, i) => (
                                <tr key={address}>
                                    <td className="text-break">
                                        <EmailLink address={address} />
                                        <div className="small text-body-secondary">{kind}</div>
                                    </td>
                                    <td>Passed it on to {mail.steps[i + 1]?.address ?? (mail.deliveredTo ? `its members, including ${mail.deliveredTo}` : 'its members')}</td>
                                    <td>
                                        {when(passedOnAt)}
                                        {receivedAt && passedOnAt && passedOnAt.time - receivedAt.time >= 1000 && (
                                            <div className="small text-body-secondary">After {secondsToTime((passedOnAt.time - receivedAt.time) / 1000)}</div>
                                        )}
                                    </td>
                                </tr>
                            ))}
                            {mail.deliveredTo && (
                                <tr>
                                    <td className="text-break">
                                        <EmailLink address={mail.deliveredTo} />
                                    </td>
                                    <td>Received it</td>
                                    <td>{when(delivered)}</td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
                {mail.findings.length > 0 && (
                    <div className="mt-3">
                        <ul className="notes mb-0 ps-3">
                            {mail.findings.map((f, i) => (
                                <li key={i} className={TONE_CLASS[f.tone]}>
                                    {f.text}
                                </li>
                            ))}
                        </ul>
                    </div>
                )}
            </div>
        </>
    );
}

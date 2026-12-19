import { describe, expect, it } from 'vitest';
import { analyze } from './analyze';
import { groupMail, replyToAdded } from './groups';
import { senderReport } from './sender';

const ams = (i: number, domain: string, signed: string) => `ARC-Message-Signature: i=${i}; a=rsa-sha256; c=relaxed/relaxed; d=${domain}; s=x; h=${signed}; bh=x; b=x`;

/** Modeled on a real message: an Outlook.com account, a group, a group in that group, then an outside member. */
const nested = [
    'Delivered-To: support@member.test',
    'Received: from mail-yx1-f72.google.com (mail-yx1-f72.google.com [74.125.224.72]) by mx.member.test with ESMTPS id 1 for <support@member.test>; Fri, 18 Dec 2026 11:49:14 -0500',
    'Received: by mail-yx1-f72.google.com with SMTP id a1 for <support@member.test>; Fri, 18 Dec 2026 08:49:13 -0800 (PST)',
    ams(3, 'google.com', 'reply-to:mime-version:subject:to:from'),
    'X-Received: by 2002:a05:690e:190c:b0:679:c0f6:2c59 with SMTP id a2; Fri, 18 Dec 2026 08:49:12 -0800 (PST)',
    'X-BeenThere: batch@office.test; h="abc=="',
    'Received: by 2002:a53:c04d:0:20b0:67a:c657:68c2 with SMTP id a3; Fri, 18 Dec 2026 08:42:29 -0800 (PST)',
    'X-Received: by 2002:a05:690e:478f:20b0:679:8c5f:3fc6 with SMTP id a4; Fri, 18 Dec 2026 08:42:29 -0800 (PST)',
    'X-BeenThere: info@office.test; h="def=="',
    'Received: by 2002:a05:690e:11cc:b0:679:9f7f:5686 with SMTP id a5; Fri, 18 Dec 2026 08:42:28 -0800 (PST)',
    ams(2, 'google.com', 'mime-version:subject:to:from'),
    ams(1, 'microsoft.com', 'From:Subject'),
    'From: Someone <someone@outlook.com>',
    'To: info@office.test',
    'Subject: hello',
    'Date: Fri, 18 Dec 2026 16:42:21 +0000',
    'X-Original-Sender: someone@outlook.com',
    'Reply-To: other@outlook.com',
    'Mailing-list: list batch@office.test; contact batch+owners@office.test',
    'X-Google-Group-Id: 1',
];
const read = (lines: string[]) => analyze(lines.join('\n'));
const without = (...names: string[]) => nested.filter((l) => !names.some((n) => l.startsWith(n)));
const texts = (lines: string[]) => groupMail(read(lines))!.findings.map((f) => f.text).join('\n');

describe('mail sent through groups', () => {
    it('follows it from the sender through each group to the member', () => {
        const mail = groupMail(read(nested))!;
        expect(mail).toMatchObject({ google: true, author: 'someone@outlook.com', deliveredTo: 'support@member.test' });
        expect(mail.steps.map((s) => [s.address, (s.passedOnAt!.time - s.receivedAt!.time) / 1000])).toEqual([
            ['info@office.test', 1],
            ['batch@office.test', 403],
        ]);
        expect(texts(nested)).toMatch(/support@member\.test isn't in To or Cc/);
        expect(texts(nested)).toMatch(/went through 2 groups/);
        expect(texts(nested)).toMatch(/batch@office\.test held it for 6m 43s/);
        expect(texts(nested)).not.toMatch(/info@office\.test held/);
    });

    it('says when the Reply-To was added on the way', () => {
        const finding = groupMail(read(nested))!.findings[0];
        expect(finding.tone).toBe('bad');
        expect(finding.text).toMatch(/other@outlook\.com.*added on the way/);
        const header = read(nested).headers.find((h) => h.field.key === 'reply-to')!;
        expect(header.facts.some((f) => /Added on the way/.test(f.value))).toBe(true);
    });

    it("doesn't claim it was added without the same signer's word for it", () => {
        // Signed from the start; only Microsoft's earlier signature lacks it, and that never lists Reply-To.
        const signedAlready = nested.map((l) => (l.startsWith('ARC-Message-Signature: i=2') ? ams(2, 'google.com', 'reply-to:subject:to:from') : l));
        expect(replyToAdded(read(signedAlready).message.headers)).toBe(false);
        expect(groupMail(read(signedAlready))!.findings[0]).toMatchObject({ tone: 'warn' });
        expect(replyToAdded(read(without('Reply-To')).message.headers)).toBe(false);
    });

    it('accepts replies to the sender, the group, or its own domain', () => {
        for (const address of ['someone@outlook.com', 'info@office.test', 'desk@office.test']) {
            expect(texts([...without('Reply-To'), `Reply-To: ${address}`])).not.toMatch(/Replies go to/);
        }
    });

    it('reads other list software, whose headers give no times', () => {
        const mail = groupMail(read(['Delivered-To: me@member.test', 'X-BeenThere: talk@lists.test', 'From: a@b.test', 'To: talk@lists.test', 'List-Id: Talk <talk.lists.test>']))!;
        expect(mail.google).toBe(false);
        expect(mail.steps).toEqual([{ address: 'talk@lists.test', receivedAt: null, passedOnAt: null }]);
    });

    it('is nothing for ordinary mail and newsletters', () => {
        expect(groupMail(read(['From: a@b.test', 'To: c@d.test', 'List-Id: News <news.b.test>']))).toBeNull();
    });

    it('reports the group to Google, not an account there', () => {
        const google = (lines: string[]) => senderReport(read(lines), null).targets.find((t) => t.who.startsWith('Google'))!.why;
        expect(google(nested)).toMatch(/sent to you by a Google Group, batch@office\.test/);
        expect(google(nested.map((l) => l.replaceAll('someone@outlook.com', 'someone@gmail.com')))).toMatch(/sent from a Google .* account/);
    });

    it('suggests telling whoever runs the group, except on public Google Groups', () => {
        expect(senderReport(read(nested), null).targets.some((t) => t.who === 'Whoever runs office.test')).toBe(true);
        expect(senderReport(read(nested.map((l) => l.replaceAll('office.test', 'googlegroups.com'))), null).targets.some((t) => /^Whoever runs/.test(t.who))).toBe(false);
    });
});

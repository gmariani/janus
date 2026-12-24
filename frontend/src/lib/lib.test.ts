import { describe, expect, it } from 'vitest';
import m365 from '../../../tests/fixtures/m365.eml?raw';
import rfc8463 from '../../../tests/fixtures/rfc8463-ed25519.eml?raw';
import sesExim from '../../../tests/fixtures/ses-exim.eml?raw';
import spamwall from '../../../tests/fixtures/spamwall-sparkpost.eml?raw';
import { parseAddressList } from './address';
import { analyze } from './analyze';
import { organizationalDomain, parseAuthResults, sourceLabel, summarizeAuth } from './auth';
import { parseDate } from './date';
import { canonicalizeBody, canonicalizeHeader, verifyDkim } from './dkimVerify';
import { decodeEncodedWords, decodeQuotedPrintable } from './encoding';
import { sesTimestamp } from './explain/amazon';
import { decodeSpamcause } from './explain/spam';
import { decodeThreadIndex } from './explain/standard';
import { formatInZone, formatUtc } from './format';
import { ipScope } from './ip';
import { findHeader, NotAnEmailError, splitMessage } from './message';
import { decodeTracking, embedInlineImages, isAttachment, isFile, isInline, leafParts, unwrapChain, unwrapLink } from './mime';
import { msgToEml, type MsgSource } from './outlook';
import { htmlFromRtf } from './rtf';
import { parseReceived, securityOf } from './received';
import { buildRoute } from './route';
import { authConflicts, checkQuery, withLive, type LiveAuth } from './liveAuth';
import { checkText, decodeDomain, findLookalikes } from './lookalike';
import { hostedBy } from './data/hosting';
import { networkTargets, originalSender, senderReport } from './sender';
import { buildStops, lookupTargets } from './stops';

const field = (name: string, value: string) => ({ index: 0, name, key: name.toLowerCase(), raw: `${name}: ${value}`, value, decoded: value });

describe('IP addresses', () => {
    it('reads the IPv4 address inside a 6to4 address', () => {
        expect(ipScope('2002:a5d:5847:0:b0:4e7:4fad:79fe')).toBe('private');
        expect(ipScope('2002:a05::1')).toBe('private');
        expect(ipScope('2002:7f00:1::')).toBe('loopback');
        expect(ipScope('2002:808:808::1')).toBe('public');
        expect(ipScope('2001:4860:4860::8888')).toBe('public');
    });
});

describe('Received headers', () => {
    it("reads the user's Exim example", () => {
        const r = parseReceived(
            'from spamwall.example.org ([203.0.113.191]:17784) by mail.hosting.example.net with esmtps  (TLS1.2) tls TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (Exim 4.100.1) (envelope-from <0100@rsend.keymimestate.com>) id 1xKQbK-00000001LyQ-2KXG for recipient@example.org; Fri, 23 Oct 2026 21:31:12 -0400',
        );
        expect(r.from).toMatchObject({ name: 'spamwall.example.org', ip: '203.0.113.191', port: 17784 });
        expect(r.by?.name).toBe('mail.hosting.example.net');
        expect(r.protocol).toBe('esmtps');
        expect(r.tls).toMatchObject({ version: 'TLS 1.2', cipher: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384' });
        expect(r.software).toBe('Exim 4.100.1');
        expect(r.envelopeFrom).toBe('0100@rsend.keymimestate.com');
        expect(r.id).toBe('1xKQbK-00000001LyQ-2KXG');
        expect(r.for).toBe('recipient@example.org');
        expect(formatUtc(r.date!.time)).toBe('2026-10-24 01:31:12 UTC');
        expect(formatInZone(r.date!.time, r.date!.offset)).toBe('Fri, 23 Oct 2026 21:31:12 -0400');
        expect(securityOf(r)).toBe('encrypted');
    });

    it('reads Postfix TLS comments and reverse DNS', () => {
        const r = parseReceived(
            'from a11-162.smtp-out.amazonses.com (a11-162.smtp-out.amazonses.com [54.240.11.162]) by spamwall.example.org (Postfix) with ESMTPS id 4cTQ1m0Xyz3kZ (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)) for <a@b.org>; Fri, 23 Oct 2026 21:31:10 -0400 (EDT)',
        );
        expect(r.from).toMatchObject({ rdns: 'a11-162.smtp-out.amazonses.com', ip: '54.240.11.162' });
        expect(r.software).toBe('Postfix');
        expect(r.tls).toMatchObject({ version: 'TLS 1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: '256/256' });
    });

    it('reads Microsoft and Sendmail styles', () => {
        const ms = parseReceived(
            'from mail-sor-f41.google.com (209.85.220.41) by DM6NAM12FT062.mail.protection.outlook.com (10.13.179.60) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.0 via Frontend Transport; Thu, 8 Jan 2026 15:22:39 +0000',
        );
        expect(ms.protocol).toBe('Microsoft SMTP Server');
        expect(ms.from?.ip).toBe('209.85.220.41');
        expect(ms.by?.ip).toBe('10.13.179.60');
        expect(ms.via).toBe('Frontend Transport');
        expect(ms.tls?.version).toBe('TLS 1.3');
        expect(ms.software).toBe('Microsoft Exchange');

        const sendmail = parseReceived('from host.example.net (host.example.net [198.51.100.7]) by mx.example.org (8.15.2/8.15.2) with ESMTP id 12ABCD (version=TLSv1.2 cipher=ECDHE-RSA-AES256-GCM-SHA384 bits=256 verify=NO); Mon, 5 Jan 2026 10:00:00 GMT');
        expect(sendmail.software).toBe('Sendmail 8.15.2');
        expect(sendmail.tls).toMatchObject({ version: 'TLS 1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', verify: 'NO' });
    });

    it('flags unencrypted, local and authenticated hops', () => {
        const plain = parseReceived('from mail.example.net (mail.example.net [198.51.100.7]) by mx.example.org with ESMTP id 1; Mon, 5 Jan 2026 10:00:00 +0000');
        expect(securityOf(plain)).toBe('unencrypted');
        const local = parseReceived('from localhost (localhost [127.0.0.1]) by mx.example.org (Postfix) with ESMTP id 2; Mon, 5 Jan 2026 10:00:00 +0000');
        expect(securityOf(local)).toBe('local');
        const auth = parseReceived('from [10.0.0.5] (Authenticated sender: jane@example.org) by smtp.example.org with ESMTPSA id 3; Mon, 5 Jan 2026 10:00:00 +0000');
        expect(auth.authenticated).toBe('jane@example.org');
        expect(auth.from?.ip).toBe('10.0.0.5');
    });

    it('reads the older Exim TLS notation and flags TLS 1.0', () => {
        const r = parseReceived(
            'from 198-51-100-253-static.hfc.comcastbusiness.net ([198.51.100.253]:36932 helo=XRX9C934E56C5A5.example.org) by host.hosting.example.net with esmtpsa (TLSv1:ECDHE-RSA-AES256-SHA:256) (Exim 4.89_1) (envelope-from <xerox@example.org>) id 1eX7lO-000FMv-T3; Thu, 04 Jan 2018 10:49:03 -0500',
        );
        expect(r.tls).toMatchObject({ version: 'TLS 1.0', cipher: 'ECDHE-RSA-AES256-SHA', bits: '256' });
        expect(r.from).toMatchObject({ helo: 'XRX9C934E56C5A5.example.org', port: 36932 });
        expect(r.software).toBe('Exim 4.89_1');
        const route = buildRoute(splitMessage('Received: from x.example.net ([198.51.100.253]) by mx.example.org with esmtpsa (TLSv1:ECDHE-RSA-AES256-SHA:256) id 1; Thu, 04 Jan 2018 10:49:03 -0500\n').headers);
        expect(route.hops[0].warnings[0]).toContain('TLS 1.0 is obsolete');
    });

    it('reads IIS pickup and SMTPSVC hops, and internal hand-offs', () => {
        const pickup = parseReceived('from mail pickup service by web1.corp.local with Microsoft SMTPSVC; Mon, 8 Jan 2018 16:02:46 -0600');
        expect(pickup).toMatchObject({ protocol: 'Microsoft SMTPSVC', software: 'Microsoft IIS SMTP' });
        expect(securityOf(pickup)).toBe('local');
        const iis = parseReceived('from web1.corp.local ([192.168.1.10]) by smtp.app.example.com with Microsoft SMTPSVC(7.5.7601.17514); Mon, 8 Jan 2018 16:02:46 -0600');
        expect(securityOf(iis)).toBe('unencrypted');
        expect(securityOf(parseReceived('from 1eYfVN-00004u-44 by in1.filter.example.com with hostsite:1000001 (Exim 4.87) id 1eYfVO-0000fI-4v; Mon, 08 Jan 2018 14:02:54 -0800'))).toBe('internal');
        expect(securityOf(parseReceived('by emcmailer; Mon, 08 Jan 2018 14:02:54 -0800'))).toBe('internal');
    });

    it('warns when a sender logs in without encryption, and separates private-network hops', () => {
        const route = buildRoute(
            splitMessage(
                [
                    'Received: from smtp.app.example.com ([203.0.113.78]) by in1.filter.example.com with esmtp (Exim 4.87) id 2; Mon, 08 Jan 2018 14:02:53 -0800',
                    'Received: from web1 ([192.168.1.10]) by smtp.app.example.com with Microsoft SMTPSVC(7.5.7601.17514); Mon, 8 Jan 2018 16:02:46 -0600',
                    'Received: from [198.51.100.219] (port=64995 helo=office1PC) by smtp.hosting.example.net with esmtpa (Exim 4.89_1) id 1; Mon, 8 Jan 2018 17:02:40 -0500',
                ].join('\n'),
            ).headers,
        );
        expect(route.hops[0].warnings[0]).toContain('logged in over an unencrypted connection');
        expect(route.warnings).toEqual([
            expect.stringContaining('2 hops were not encrypted (hops 1, 3)'),
            expect.stringContaining('inside a private network'),
        ]);
    });

    it('reads bracketed IPv6 address literals', () => {
        const r = parseReceived('from [IPv6:2001:db8::1] (unknown [IPv6:2001:db8::1]) by mx.example.org with ESMTPS id x; Mon, 5 Jan 2026 10:00:00 +0000');
        expect(r.from?.ip).toBe('2001:db8::1');
        expect(r.from?.noRdns).toBe(true);
    });
});

describe('analyze', () => {
    const ses = analyze(sesExim);

    it('builds the route bottom-up with delays', () => {
        const hops = ses.route.hops;
        expect(hops.map((h) => h.from?.rdns ?? h.from?.name)).toEqual(['a11-162.smtp-out.amazonses.com', 'spamwall.example.org', 'mail.hosting.example.net']);
        expect(hops.map((h) => h.by?.name)).toEqual(['spamwall.example.org', 'mail.hosting.example.net', 'mail.hosting.example.net']);
        expect(hops.map((h) => h.delay)).toEqual([null, 2, 1]);
        expect(hops.map((h) => h.security)).toEqual(['encrypted', 'encrypted', 'local']);
        expect(ses.route.totalSeconds).toBe(44);
        expect(ses.route.originIp).toBe('54.240.11.162');
    });

    it('recognizes Amazon SES and groups its headers', () => {
        expect(ses.services[0].service.name).toBe('Amazon SES');
        const outgoing = ses.headers.find((h) => h.field.key === 'x-ses-outgoing')!;
        expect(outgoing.service).toBe('Amazon SES');
        expect(outgoing.facts.find((f) => f.label === 'SES outbound IP')?.value).toBe('54.240.11.162');
        const feedback = ses.headers.find((h) => h.field.key === 'feedback-id')!;
        expect(feedback.service).toBe('Amazon SES');
        expect(feedback.summary).toContain('US East (N. Virginia)');
        expect(feedback.facts[0]).toMatchObject({ label: 'AWS region', raw: 'us-east-1' });
        expect(feedback.facts.map((f) => f.label)).toEqual(['AWS region', 'Feedback loop sender', 'Campaign id', 'Customer id', 'Other id']);
    });

    it('decodes the send time hidden in SES message ids', () => {
        expect(formatUtc(sesTimestamp('010001a16b87e2b3-26f74ee6-4f88-48cc-8978-de87228e21df-000000')!)).toBe('2026-10-24 01:30:29 UTC');
        const messageId = ses.headers.find((h) => h.field.key === 'message-id')!;
        // Written in UTC, so no second UTC row.
        expect(messageId.facts.map((f) => f.label)).toEqual(expect.arrayContaining(['Sent by SES', 'Your time']));
        expect(messageId.facts.map((f) => f.label)).not.toContain('UTC');
    });

    it('summarizes authentication and alignment', () => {
        expect(ses.auth.fromDomain).toBe('keymimestate.com');
        expect(ses.auth.spf).toMatchObject({ verdict: 'pass', domain: 'rsend.keymimestate.com', aligned: true });
        expect(ses.auth.dkimVerdict).toMatchObject({ verdict: 'pass', aligned: true });
        expect(ses.auth.dkimVerdict.domains).toEqual(['keymimestate.com', 'amazonses.com']);
        expect(ses.auth.dmarc).toMatchObject({ verdict: 'pass', policy: 'quarantine' });
    });

    it('decodes the subject and MIME parts', () => {
        expect(ses.subject).toBe('Your October statement is ready — Keymime');
        const parts = leafParts(ses.mime!);
        expect(parts.map((p) => [p.path, p.type])).toEqual([
            ['1', 'text/plain'],
            ['2', 'text/html'],
        ]);
        expect(parts[0].text).toContain('statement is ready — view it at https://keymimestate.com/statements/2026-10');
    });

    it('reads a Microsoft 365 message', () => {
        const a = analyze(m365);
        expect(a.route.hops).toHaveLength(6);
        expect(a.route.hops[0]).toMatchObject({ security: 'encrypted', authenticated: 'yes' });
        expect(a.route.hops[0].from?.ip).toBe('73.22.41.10');
        expect(a.route.hops[1].security).toBe('internal');
        expect(a.route.hops[5].security).toBe('encrypted');
        expect(a.auth.results[0].authservId).toBe('');
        expect(a.auth.dmarc.verdict).toBe('pass');
        const names = a.services.map((s) => s.service.name);
        expect(names).toContain('Microsoft (Exchange / Outlook)');
        expect(names).toContain('Google (Gmail / Workspace)');
        const forefront = a.headers.find((h) => h.field.key === 'x-forefront-antispam-report')!;
        expect(forefront.summary).toBe('Spam filtering verdict: Not spam.');
        expect(forefront.facts.find((f) => f.label === 'Spam Confidence Level (SCL)')).toMatchObject({ value: 'Not spam', raw: '1' });
        expect(forefront.facts.find((f) => f.label === 'Country/Region (CTRY)')?.value).toBe('US');
    });

    it('turns SpamAssassin rules into rows, in both list formats, using the report for descriptions', () => {
        const a = analyze(
            [
                'X-Spam-Status: No, hits=3.6 tagged_above=1 required=5 tests=[BAYES_99,',
                '\tRCVD_IN_UCEPROTECT1, SW_CUSTOM]',
                'X-Spam-Test-Scores: DKIM_SIGNED=0.1,DKIM_VALID=-0.1,MY_RULE=0.5',
                'X-Spam-Report:',
                '\t*  0.5 MY_RULE Something the admin wrote',
                'From: a@example.com',
            ].join('\n'),
        );
        const rules = (key: string) => a.headers.find((h) => h.field.key === key)!.rules;
        expect(rules('x-spam-status').map((r) => [r.name, r.points, !!r.meaning])).toEqual([
            ['BAYES_99', null, true],
            ['RCVD_IN_UCEPROTECT1', null, true],
            ['SW_CUSTOM', null, false],
        ]);
        expect(rules('x-spam-test-scores').map((r) => [r.name, r.points])).toEqual([
            ['DKIM_SIGNED', 0.1],
            ['DKIM_VALID', -0.1],
            ['MY_RULE', 0.5],
        ]);
        expect(rules('x-spam-test-scores')[2].meaning).toBe('Something the admin wrote');
        expect(rules('x-spam-status')[0].url).toBe('https://duckduckgo.com/?q=%22BAYES_99%22%20spamassassin');
    });
});

describe('mailing list links', () => {
    const read = (...lines: string[]) => analyze(['From: a@sender.test', 'To: b@example.com', ...lines].join('\n')).headers.at(-1)!;

    it('lists the web page and address, and names the group', () => {
        const post = read('List-Post: <https://groups.google.com/a/example.com/group/team/post>,', ' <mailto:team@example.com>');
        expect(post.summary).toBe('Where to send a message to everyone in the group team@example.com.');
        expect(post.facts).toMatchObject([
            { label: 'Web page', value: 'https://groups.google.com/a/example.com/group/team/post', kind: 'url' },
            { label: 'By email', value: 'team@example.com', kind: 'email', mailto: 'mailto:team@example.com' },
        ]);
    });

    it('shows what a mailto: link fills in', () => {
        const { facts } = read('List-Unsubscribe: <mailto:leave@example.com?subject=unsubscribe%20me>');
        expect(facts.map((f) => [f.label, f.value])).toEqual([['By email', 'leave@example.com'], ['Subject', 'unsubscribe me']]);
    });

    it('points out a header left by an earlier group', () => {
        const { facts } = read('X-BeenThere: all@example.com', 'X-BeenThere: info@example.com', 'List-Subscribe: <https://groups.google.com/a/example.com/group/info/subscribe>');
        expect(facts.at(-1)).toMatchObject({ label: 'Note', value: 'This is about info@example.com, not all@example.com, the group that sent it to you.' });
    });

    it('only links to web and email addresses', () => {
        expect(read('List-Help: <javascript:alert(1)>').facts.some((f) => f.kind || f.mailto)).toBe(false);
        expect(read('List-Post: NO (posting not allowed)').facts[0].value).toBe('Not allowed');
    });
});

describe('gateway and mail app headers', () => {
    const read = (...lines: string[]) => analyze(['From: a@sender.test', 'To: b@example.com', ...lines].join('\n')).headers;

    it('groups Cisco headers, and the ones its administrators add, under Cisco', () => {
        const headers = read('X-ThreatScanner-Verdict: Positive', 'X-Amp-Result: SKIPPED(no attachment in message)', 'X-ACME-ESA-DMARC: quarantine', 'cesdetect: spam').slice(2);
        expect(headers.map((h) => [h.service, h.unrecognized])).toEqual(headers.map(() => ['Cisco Secure Email (IronPort)', false]));
        expect(headers[0].facts[0]).toMatchObject({ value: 'Positive', tone: 'bad' });
        expect(headers[1].facts[0].value).toBe('Not checked: no attachment in message');
    });

    it("reads gateways' and senders' IP headers as addresses, so they get a flag and place", () => {
        expect(read('X-IronPort-RemoteIP: 192.0.2.10', 'X-Mailgun-Sending-Ip: 192.0.2.11').slice(2).map((h) => h.facts[0])).toMatchObject([
            { value: '192.0.2.10', kind: 'ip' },
            { value: '192.0.2.11', kind: 'ip' },
        ]);
    });

    it('reads sensitivity labels', () => {
        const id = '2096f6a2-d2f7-48be-b329-b73aaa526e5d';
        expect(read('msip_labels: ')[2].facts[0].value).toBe('None');
        expect(read(`msip_labels: MSIP_Label_${id}_Enabled=true; MSIP_Label_${id}_SetDate=2026-12-01T10:00:00Z; MSIP_Label_${id}_Name=Confidential`)[2].facts.map((f) => f.value)).toEqual(['Confidential', '2026-12-01T10:00:00Z']);
    });

    it("shows the readable part of Google's forwarding header", () => {
        expect(read('X-Forwarded-Encrypted: i=3; AL+hEr/abc=@example.com')[2].facts[0]).toMatchObject({ value: 'example.com', kind: 'domain' });
    });
});

describe('cPanel email archive headers', () => {
    const read = (...lines: string[]) => analyze(['From: a@sender.test', 'To: info@example.com', 'Envelope-to: info@example.com', ...lines].join('\n'));
    const header = (analysis: ReturnType<typeof read>, key: string) => analysis.headers.find((h) => h.field.key === key)!;

    it('explains them under cPanel, without calling cPanel the sender', () => {
        const analysis = read('X-Archive-Type: incoming', 'X-Archive-Recipient: info@example.com');
        expect(analysis.services.map((s) => [s.service.name, s.side])).toEqual([['cPanel (Exim)', null]]);
        expect(header(analysis, 'x-archive-type')).toMatchObject({ unrecognized: false, service: 'cPanel (Exim)', facts: [{ value: 'Incoming mail' }] });
        expect(header(analysis, 'x-archive-recipient').facts).toEqual([{ label: 'Archived for', value: 'info@example.com', kind: 'email' }]);
    });

    it('points out a mailbox other than the one it was addressed to', () => {
        const { facts } = header(read('X-Archive-Recipient: mike@other.test'), 'x-archive-recipient');
        expect(facts[1]).toMatchObject({ label: 'Note', value: 'The message was addressed to info@example.com.' });
    });

    it('reads a bare user name as the hosting account', () => {
        expect(header(read('X-Archive-Recipient: exampleuser'), 'x-archive-recipient').facts).toEqual([{ label: 'Hosting account', value: 'exampleuser' }]);
    });
});

describe('who sent it and where to report it', () => {
    const network = (abuseEmail: string, organization: string) => ({ registry: 'ARIN', url: null, handle: 'NET-1', name: 'NET', country: null, range: null, cidrs: [], organization, abuseEmail, abusePhone: null });

    it('finds where the recipient took over, and which services were on the sending side', () => {
        const ses = analyze(sesExim);
        expect(ses.handoff).toBe(0);
        expect(ses.services.find((s) => s.service.name === 'Amazon SES')?.side).toBe('sending');

        const ms = analyze(m365);
        expect(ms.handoff).toBe(2);
        expect(ms.route.hops[2].from?.ip).toBe('209.85.220.41');
        expect(ms.services.find((s) => s.service.name === 'Google (Gmail / Workspace)')?.side).toBe('sending');
        expect(ms.services.find((s) => s.service.name === 'Microsoft (Exchange / Outlook)')?.side).toBe('receiving');
    });

    it("sees through a gateway's own content-filter loop (\"by localhost\") to the real sending server", () => {
        const a = analyze(spamwall);
        const handoff = a.route.hops[a.handoff!];
        expect(handoff.from?.ip).toBe('156.70.3.103');
        expect(checkQuery(a)).toMatchObject({ ip: '156.70.3.103', mailFrom: 'msprvs1=20759SRLLI8Ho=bounces-274689-4@bounce.eventbrite.com' });
        expect(a.route.hops.map((h) => h.security)).toEqual(['unencrypted', 'encrypted', 'local', 'local', 'encrypted', 'local']);
        // SparkPost's internal host name gives way to the public one the gateway saw.
        expect(buildStops(a.route, a.handoff).map((s) => [s.name, s.sender])).toEqual([
            ['10.90.8.225', false],
            ['mta-70-3-103.eventbrite.com.sparkpostmail.com', true],
            ['spamwall.example.org', false],
            ['mail.hosting.example.net', false],
        ]);
    });

    it("doesn't mistake the sender's own Exchange relaying to itself for the receiver's side", () => {
        const a = analyze(
            [
                'Received: from mx.example.org (mx.example.org [203.0.113.5]) by mail.example.org with ESMTPS id 1; Tue, 27 Oct 2026 11:23:57 -0400',
                'Received: from hybrid.sender.test (hybrid.sender.test [66.244.119.124]) (using TLSv1.2) by mx.example.org with ESMTPS id 2; Tue, 27 Oct 2026 11:22:49 -0400',
                'Received: from exch01.SENDER.local (10.0.3.25) by exch01.SENDER.local (10.0.3.25) with Microsoft SMTP Server (version=TLS1_2) id 15.2; Tue, 27 Oct 2026 11:22:46 -0400',
                'Received: from Web5 (10.0.9.154) by exch01.SENDER.local (10.0.3.25) with Microsoft SMTP Server id 15.2 via Frontend Transport; Tue, 27 Oct 2026 11:22:46 -0400',
                'From: a@sender.test',
                'To: b@example.org',
            ].join('\n'),
        );
        expect(a.route.hops[a.handoff!].from?.ip).toBe('66.244.119.124');
        expect(checkQuery(a).ip).toBe('66.244.119.124');
        // The Exchange server is shown under its public name, with its internal one kept, and marked as the sender.
        const stops = buildStops(a.route, a.handoff);
        expect(stops.map((s) => s.name)).toEqual(['Web5', 'hybrid.sender.test', 'mx.example.org', 'mail.example.org']);
        expect(stops[1]).toMatchObject({ ip: '66.244.119.124', internal: { name: 'exch01.SENDER.local', ip: '10.0.3.25' }, sender: true });
    });

    it('sends SES abuse to Amazon, quoting the account ids, and merges the matching network owner', () => {
        const a = analyze(sesExim);
        expect(networkTargets(a)).toEqual(['54.240.11.162']);
        const report = senderReport(a, { '54.240.11.162': network('email-abuse@amazon.com', 'Amazon Web Services, Inc.') });
        expect(report.targets[0]).toMatchObject({ who: 'Amazon SES', email: 'email-abuse@amazon.com' });
        expect(report.targets[0].quote.map((q) => q.name)).toEqual(['Feedback-ID', 'Message-ID']);
        expect(report.targets[0].why).toContain('Also the registered abuse contact for 54.240.11.162');
        expect(report.targets.filter((t) => t.source === 'registry')).toHaveLength(0);
        expect(report.findings).toEqual([]);
        // The summary names the service and its ids, not the raw headers.
        const service = report.actual.find((i) => i.label === 'Sent through')!;
        expect(service.value).toBe('Amazon SES');
        expect(service.details?.map((d) => d.label)).toEqual(['Kind', 'Customer id', 'Other id']);
        expect(report.actual.some((i) => i.label === 'Sending server')).toBe(false);
        // The server is named on its own, even behind a known service.
        expect(report.server).toMatchObject({ ip: '54.240.11.162' });
    });

    it('sends turboSMTP abuse to serversmtp.com, quoting the account and message ids', () => {
        const a = analyze(
            [
                'Received: from ebifccidgbeb.ams03.turbo-smtp.net (ebifccidgbeb.ams03.turbo-smtp.net [185.228.36.141]) (using TLSv1.2) by mx.example.org (Postfix) with ESMTPS id 79D059B392CB for <you@example.org>; Tue, 17 Nov 2026 15:07:08 -0500 (EST)',
                'DKIM-Signature: v=1; a=rsa-sha256; d=sender.test; s=turbo-smtp; c=relaxed/relaxed; h=from:to:subject; bh=x; b=x',
                'X-Account-Id: 23361182',
                'X-Relay-Id: 2234062577699315712',
                'X-Message-Id: 2234062577699315712',
                'Received: from 65.98.127.17 by turbo-smtp.com with SMTP; 17 Nov 2026 20:07:05 -0000',
                'X-TurboSMTP-Tracking: 64-0164769e-00001f00fc13edc2e000-000-4875f8ad',
                'From: "Henry" <henry@sender.test>',
                'To: <you@example.org>',
                'Subject: Escape the agency trap',
            ].join('\n'),
        );
        const turbo = a.services.find((s) => s.service.name === 'turboSMTP');
        expect(turbo?.side).toBe('sending');
        const report = senderReport(a, null);
        expect(report.targets[0]).toMatchObject({ who: 'turboSMTP', email: 'abuse@serversmtp.com' });
        expect(report.targets[0].quote.map((q) => q.name)).toEqual(['X-Account-Id', 'X-Relay-Id', 'X-TurboSMTP-Tracking']);
    });

    it('reports the sending mailbox provider and the networks, not the recipient\'s own provider', () => {
        const a = analyze(m365);
        const report = senderReport(a, { '209.85.220.41': network('network-abuse@google.com', 'Google LLC'), '73.22.41.10': network('abuse@comcast.net', 'Comcast Cable') });
        const who = report.targets.map((t) => t.who);
        expect(who[0]).toBe('Google (Gmail / Workspace)');
        expect(who).not.toContain('Microsoft (Exchange / Outlook)');
        expect(who).toContain('Google LLC');
        expect(who).toContain('Comcast Cable');
        expect(who).not.toContain('The registrar of gmail.com');
        expect(report.actual.find((i) => i.label === 'Sent through')?.value).toBe('Google (Gmail / Workspace)');
    });

    it('sends Outlook spam to abuse@microsoft.com, and spam from an Azure server to its forms', () => {
        const outlook = analyze(
            [
                'Received: from mail-x.outbound.protection.outlook.com (mail-x.outbound.protection.outlook.com [40.92.1.1]) by mx.example.org with ESMTPS id 1; Tue, 22 Dec 2026 10:00:00 -0500',
                'X-MS-Exchange-CrossTenant-id: 84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa',
                'From: a@outlook.com',
                'To: b@example.org',
            ].join('\n'),
        );
        const report = senderReport(outlook, { '40.92.1.1': network('abuse@microsoft.com', 'Microsoft Corporation') });
        expect(report.targets[0]).toMatchObject({ who: 'Microsoft (Exchange / Outlook)', email: 'abuse@microsoft.com', url: null });
        expect(report.targets.filter((t) => t.source === 'registry')).toHaveLength(0);

        const azure = analyze(
            ['Received: from vm1 (vm1 [20.1.2.3]) by mx.example.org with ESMTP id 1; Tue, 22 Dec 2026 10:00:00 -0500', 'From: a@sender.test', 'To: b@example.org'].join('\n'),
        );
        const target = senderReport(azure, { '20.1.2.3': network('abuse@microsoft.com', 'Microsoft Corporation') }).targets.find((t) => t.source === 'registry');
        expect(target).toMatchObject({ url: 'https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Spam' });
        expect(target?.forms?.[0].url).toBe('https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Malware');
    });

    it('sends mail from a Google Cloud server to the Google Cloud form, naming Compute Engine', () => {
        const read = (from: string) => analyze([`Received: from ${from} by mx.example.org with ESMTP id 1; Tue, 22 Dec 2026 10:00:00 -0500`, 'From: a@sender.test', 'To: b@example.org'].join('\n'));
        const cloud = (from: string, networks: Parameters<typeof senderReport>[1]) => senderReport(read(from), networks).targets.filter((t) => t.who === 'Google Cloud');
        const form = 'https://support.google.com/code/contact/cloud_platform_report?hl=en';

        // Known from the name alone, in both the forms servers write it; the registry's answer doesn't add a second entry.
        for (const from of ['4.3.2.34.bc.googleusercontent.com (HELO sender.test) ([34.2.3.4])', '4.3.2.34.bc.googleusercontent.com ([34.2.3.4]:36812 helo=sender.test)']) {
            for (const networks of [null, { '34.2.3.4': network('google-cloud-compliance@google.com', 'Google LLC') }]) {
                const found = cloud(from, networks);
                expect(found).toHaveLength(1);
                expect(found[0]).toMatchObject({ url: form, email: null });
                expect(found[0].quote.slice(0, 2)).toEqual([{ name: 'Service', value: 'Compute Engine' }, { name: 'IP address', value: '34.2.3.4' }]);
            }
        }
        // A server with a name of its own is known from the registry; the service isn't.
        const named = cloud('mail.sender.test (mail.sender.test [34.2.3.4])', { '34.2.3.4': network('google-cloud-compliance@google.com', 'Google LLC') });
        expect(named[0].quote.map((q) => q.name)).not.toContain('Service');
        // Someone else's server using such a name.
        expect(cloud('4.3.2.34.bc.googleusercontent.com (unknown [198.51.100.7])', null)).toHaveLength(0);
    });

    it('knows pages hosted by Microsoft, for its URL report forms', () => {
        expect(hostedBy('contoso-my.sharepoint.com')?.name).toBe('Microsoft');
        expect(hostedBy('evil.z13.web.core.windows.net')?.forms.map((f) => f.url)).toEqual([
            'https://msrc.microsoft.com/report/abuse?ThreatType=URL&IncidentType=Phishing',
            'https://msrc.microsoft.com/report/abuse?ThreatType=URL&IncidentType=Malware',
        ]);
        expect(hostedBy('nam12.safelinks.protection.outlook.com')).toBeNull();
        expect(hostedBy('notsharepoint.com')).toBeNull();
    });

    it("gives Google's report form what it asks for (From, headers, subject, body), not the Message-ID", () => {
        const a = analyze(`${m365.trimEnd()}\n\n<p>Hello&nbsp;there</p>\n`);
        const google = senderReport(a, null).targets.find((t) => t.who === 'Google (Gmail / Workspace)');
        const quote = Object.fromEntries((google?.quote ?? []).map((q) => [q.name, q]));
        expect(Object.keys(quote)).toEqual(['From', 'Headers', ...(a.subject ? ['Subject'] : []), 'Body']);
        expect(quote.From.value).toBe(a.from?.address);
        expect(quote.Headers).toMatchObject({ block: true });
        expect(quote.Headers.value).toBe(a.message.headers.map((f) => f.raw).join('\n'));
        expect(quote.Body.value).toContain('Hello');
    });

    it('flags an account that logged in as someone other than the From address', () => {
        const a = analyze(
            [
                'Received: from [198.51.100.9] (Authenticated sender: bob@cheap-host.example) by smtp.cheap-host.example with ESMTPSA id 1; Mon, 5 Jan 2026 10:00:00 +0000',
                'From: "PayPal Support" <service@paypal.com>',
                'To: you@example.org',
                'Subject: Your account is limited',
            ].join('\n'),
        );
        const report = senderReport(a, null);
        expect(report.actual[0]).toMatchObject({ label: 'Genuine?', tone: 'warn', value: 'Unproven: nothing ties it to paypal.com' });
        expect(report.actual[1]).toMatchObject({ label: 'Account', value: 'bob@cheap-host.example' });
        expect(report.actual.find((i) => i.label === 'Sending server')?.value).toBe('198.51.100.9');
        expect(report.server).toMatchObject({ ip: '198.51.100.9' });
        expect(report.findings[0]).toMatchObject({ tone: 'bad', text: expect.stringContaining('Sent by the account bob@cheap-host.example, but the From address claims service@paypal.com') });
    });
});

describe('explaining authentication headers part by part', () => {
    it('explains every property, comment and extra method in Authentication-Results', () => {
        const a = analyze(
            [
                'Authentication-Results: dkim.mail-tester.com;',
                '\tdkim=pass (2048-bit key; unprotected) header.d=example.com header.i=@example.com header.a=rsa-sha256 header.s=default header.b=PL0PsWfu;',
                '\tdkim-atps=neutral',
                'Authentication-Results: mail-tester.com; dmarc=pass (p=none dis=none) header.from=example.com',
                'From: a@example.com',
            ].join('\n'),
        );
        // Every row: "Name (code)" with the decoded value, the raw value kept for the tooltip.
        const facts = a.headers.flatMap((h) => h.facts);
        const row = (label: string) => facts.find((f) => f.label === label);
        expect(row('Signature Prefix (header.b)')).toMatchObject({ value: 'PL0PsWfu' });
        expect(row('Signing Domain (header.d)')).toMatchObject({ value: 'example.com', kind: 'domain' });
        expect(row('Key Size')).toMatchObject({ value: '2048 bits' });
        expect(row('DKIM Authorized Third-Party Signatures (dkim-atps)')).toMatchObject({ value: 'Neutral', raw: 'neutral' });
        expect(row('Disposition (dis)')).toMatchObject({ value: 'Delivered normally', raw: 'none' });
        expect(row('Published Policy (p)')).toMatchObject({ value: 'None (monitor only)', raw: 'none' });
        expect(facts.some((f) => / — |·/.test(`${f.label}${f.value}`))).toBe(false);
    });

    it('lists DKIM-Signature tags in the order written, as "Name (tag)" rows', () => {
        const dkim = analyze(sesExim).headers.find((h) => h.field.key === 'dkim-signature')!;
        expect(dkim.facts.slice(0, 4).map((f) => f.label)).toEqual(['Version (v)', 'Algorithm (a)', 'Query Method (q)', 'Canonicalization (c)']);
        expect(dkim.facts[1]).toMatchObject({ value: 'RSA with SHA-256', raw: 'rsa-sha256' });
        expect(dkim.facts.find((f) => f.label === 'Signing Domain (d)')).toMatchObject({ kind: 'domain' });
        expect(dkim.facts.map((f) => f.label)).toContain('Key location');
    });

    it('breaks down Exchange server names, encoded subjects, and gives every header a labeled row', () => {
        const a = analyze(
            [
                'X-MS-TrafficTypeDiagnostic: MW4PR04MB7380:EE_|BN7NAM10FT063:EE_',
                'X-Microsoft-Antispam: BCL:0;ARA:13230040|4022899009;',
                'MIME-Version: 1.0',
                'X-Some-Unknown: hello',
                `Subject: =?utf-8?Q?Caf=C3=A9_menu?=`,
                sesExim.replace(/^Subject:.*\n/m, ''),
            ].join('\n'),
        );
        const facts = (key: string) => a.headers.find((h) => h.field.key === key)!.facts;
        const traffic = facts('x-ms-traffictypediagnostic');
        expect(traffic.filter((f) => f.label === 'Server').map((f) => f.value)).toEqual(['MW4PR04MB7380', 'BN7NAM10FT063']);
        expect(traffic.find((f) => f.label === 'Role')?.value).toBe('Mailbox server');
        expect(traffic.find((f) => f.label === 'Forest' && f.raw === 'NAM10')?.value).toBe('North America');
        expect(facts('x-microsoft-antispam').find((f) => f.label === 'Anti-spam Rules Applied (ARA)')).toMatchObject({ value: '2 matched', raw: '13230040|4022899009' });
        expect(facts('mime-version')).toEqual([{ label: 'Version', value: '1.0' }]);
        expect(facts('x-some-unknown')).toEqual([{ label: 'Value', value: 'hello' }]);
        const subject = facts('subject');
        expect(subject[0]).toMatchObject({ label: 'Text', value: 'Café menu' });
        expect(subject.find((f) => f.label === 'Character set')?.value).toBe('UTF-8');
        expect(subject.find((f) => f.label === 'Encoding')?.value).toBe('Quoted-printable');
    });

    it('unscrambles OVH X-VR-SPAMCAUSE', () => {
        // Encode by finding, for each character, a letter pair that decodes to it.
        const letters = 'abcdefghijklmnopqrstuvwxyz';
        const encode = (text: string) =>
            [...text]
                .map((ch) => {
                    for (const a of letters) for (const b of letters) if (decodeSpamcause(a + b) === ch) return a + b;
                    throw new Error(`no pair for ${ch}`);
                })
                .join('');
        const plain = 'gggruggvucftvghtrhhoucdtuddrfeelgedrvdduucetufdoteggodetrfcurfhrohhfihhlvgemucfqggfjpdevjffgvefmvefgne';
        expect(decodeSpamcause(encode('rule: SPAM; score: 7'))).toBe('rule: SPAM; score: 7');
        expect(decodeSpamcause(plain)).not.toBeNull();
        const a = analyze(`X-VR-SPAMCAUSE: ${encode('score: 7; rule: SPAM')}\n${sesExim}`);
        expect(a.headers.find((h) => h.field.key === 'x-vr-spamcause')!.facts).toEqual([
            { label: 'score', value: '7', mono: true },
            { label: 'rule', value: 'SPAM', mono: true },
        ]);
    });

    it('labels Microsoft rule ids it can, and finds the original sender behind a gateway', () => {
        const a = analyze(
            [
                'X-Microsoft-Antispam: BCL:0;ARA:35100500006|4022899009;',
                'X-MS-Exchange-ExternalOriginalInternetSender: ip=[203.0.113.5];domain=mail.spammer.example',
                sesExim,
            ].join('\n'),
        );
        const ara = a.headers.find((h) => h.field.key === 'x-microsoft-antispam')!.facts.filter((f) => f.label === 'Rule');
        expect(ara).toEqual([
            expect.objectContaining({ value: 'Probably: Embedded image', raw: '35100500006' }),
            expect.objectContaining({ value: 'Unknown', raw: '4022899009' }),
        ]);
        const original = a.headers.find((h) => h.field.key === 'x-ms-exchange-externaloriginalinternetsender')!.facts;
        expect(original[0]).toMatchObject({ label: 'Original Sender IP (ip)', value: '203.0.113.5', kind: 'ip' });
        expect(originalSender(a)).toEqual({ ip: '203.0.113.5', domain: 'mail.spammer.example' });
        expect(networkTargets(a)[0]).toBe('203.0.113.5');

        // Not on the Received path: it becomes the first stop, and the sending server instead of the gateway.
        const stops = buildStops(a.route, a.handoff);
        expect(stops[0]).toMatchObject({ name: 'mail.spammer.example', ip: '203.0.113.5', original: 'record-only', sender: true, hopIn: null });
        expect(stops.filter((s) => s.sender)).toHaveLength(1);
        expect(lookupTargets(a.route).ips).toContain('203.0.113.5');

        // Already on the path: that stop is marked, nothing is added.
        const onPath = analyze(`X-MS-Exchange-ExternalOriginalInternetSender: ip=[54.240.11.162];domain=a.example\n${sesExim}`);
        const marked = buildStops(onPath.route, onPath.handoff);
        expect(marked).toHaveLength(buildStops(analyze(sesExim).route, null).length);
        expect(marked.find((s) => s.original)).toMatchObject({ ip: '54.240.11.162', original: 'received', sender: true });
    });

    it('reads the address out of X-Report-Abuse', () => {
        const report = analyze(`X-Report-Abuse: <mailto:abuse@example.com>\n${sesExim}`).headers.find((h) => h.field.key === 'x-report-abuse')!;
        expect(report.facts).toEqual([{ label: 'Email', value: 'abuse@example.com', kind: 'email' }]);
    });
});

describe('DKIM verification', () => {
    it('canonicalizes like RFC 6376 §3.4.6', () => {
        expect(canonicalizeHeader('A: X', 'relaxed') + canonicalizeHeader('B : Y\t\n\tZ  ', 'relaxed')).toBe('a:Xb:Y Z');
        expect(canonicalizeBody(' C \nD \t E\n\n\n', 'relaxed')).toBe(' C\r\nD E\r\n');
        expect(canonicalizeBody(' C \nD \t E\n\n\n', 'simple')).toBe(' C \r\nD \t E\r\n');
        expect(canonicalizeBody('', 'simple')).toBe('\r\n');
        expect(canonicalizeBody('\n\n', 'relaxed')).toBe('');
    });

    it('verifies the RFC 8463 Ed25519 example (including a header listed twice in h=)', async () => {
        const m = splitMessage(rfc8463);
        const signature = summarizeAuth(m.headers).dkim[0];
        const key = { publicKey: '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', keyType: 'ed25519' };
        expect(await verifyDkim(signature, m.headers, m.body, key)).toMatchObject({ bodyHashOk: true, signatureOk: true, error: null });

        const tampered = splitMessage(rfc8463.replace('Is dinner ready?', 'Is lunch ready?').replace('Joe.', 'Bob.'));
        expect(await verifyDkim(summarizeAuth(tampered.headers).dkim[0], tampered.headers, tampered.body, key)).toMatchObject({ bodyHashOk: false, signatureOk: false });
    });

    it('ignores blank lines a mail app added between the headers and the body when saving', async () => {
        const saved = splitMessage(rfc8463.replace(/\r?\n\r?\n/, '\n\n\n\n'));
        const result = await verifyDkim(summarizeAuth(saved.headers).dkim[0], saved.headers, saved.body, { publicKey: '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', keyType: 'ed25519' });
        expect(result).toMatchObject({ bodyHashOk: true, signatureOk: true });
        expect(result.bodyNote).toContain('2 blank lines');
    });
});

describe('message parsing', () => {
    it('unfolds headers and accepts a headers-only paste', () => {
        const m = splitMessage('Subject: one\n\ttwo\nFrom: a@b.c\n');
        expect(m.headers.map((h) => h.value)).toEqual(['one two', 'a@b.c']);
        expect(m.hasBody).toBe(false);
    });

    describe('headers whose folding was flattened when copied', () => {
        const flat = [
            'X-Envelope-From:',
            '<bounces@sendgrid.net>',
            'Received: from s.outbound-mail.sendgrid.net (s.outbound-mail.sendgrid.net [159.183.229.125])',
            '(using TLSv1.2 with cipher ECDHE-RSA-AES128-GCM-SHA256 (128/128 bits))',
            'by spamwall.example.com (SpamWall) with ESMTPS id 108839B3935D',
            'for <accounting@example.com>; Thu, 17 Dec 2026 17:44:43 -0500 (EST)',
            'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=sendgrid.net;',
            'h=from:subject:date:mime-version:reply-to:to:content-type:cc:',
            'content-type:date:from:subject:to;',
            's=smtpapi; t=1797547481;',
            'Subject: Invoice',
            'Content-Type: text/plain',
            '',
            'Body',
        ].join('\n');

        it('leaves unindented lines out by default, and counts them', () => {
            const m = splitMessage(flat);
            expect(m.repaired).toBe(false);
            expect(m.misfolded).toBe(6);
            expect(findHeader(m.headers, 'received')?.value).toBe('from s.outbound-mail.sendgrid.net (s.outbound-mail.sendgrid.net [159.183.229.125])');
            expect(m.warnings[0]).toContain('5 lines in the headers are neither a header nor indented');
        });

        it('joins them to the header above in compatibility mode', () => {
            const m = splitMessage(flat, { repair: true });
            expect(m.repaired).toBe(true);
            expect(m.misfolded).toBe(7);
            expect(m.headers.map((h) => h.name)).toEqual(['X-Envelope-From', 'Received', 'DKIM-Signature', 'Subject', 'Content-Type']);
            expect(findHeader(m.headers, 'x-envelope-from')?.value).toBe('<bounces@sendgrid.net>');
            expect(findHeader(m.headers, 'received')?.value).toContain('by spamwall.example.com (SpamWall) with ESMTPS id 108839B3935D for <accounting@example.com>;');
            expect(findHeader(m.headers, 'dkim-signature')?.value).toContain('cc: content-type:date:from:subject:to; s=smtpapi;');
            expect(findHeader(m.headers, 'content-type')?.value).toBe('text/plain');
        });

        it('finds nothing to repair in a properly folded message', () => {
            expect(splitMessage('Subject: one\n\ttwo\nTo: a@b.c,\n d@e.f\nFrom: a@b.c\n').misfolded).toBe(0);
        });
    });

    it('rejects text that is not an email', () => {
        expect(() => splitMessage('Hello there, how are you?')).toThrow(NotAnEmailError);
    });

    it('decodes RFC 2047 words, joining split multi-byte characters', () => {
        expect(decodeEncodedWords('=?UTF-8?B?w6k=?= =?UTF-8?Q?t=C3=A9?=')).toBe('été');
        expect(decodeEncodedWords('=?UTF-8?B?w6k=?= plain')).toBe('é plain');
        expect(decodeEncodedWords('=?ISO-8859-1?Q?caf=E9?=')).toBe('café');
        expect(new TextDecoder().decode(decodeQuotedPrintable('a=3Db=\nc'))).toBe('a=bc');
    });

    it('parses address lists and groups', () => {
        expect(parseAddressList('"Doe, Jane" <jane@example.com>, bob@example.org (Bob)')).toEqual([
            { name: 'Doe, Jane', address: 'jane@example.com', domain: 'example.com' },
            { name: 'Bob', address: 'bob@example.org', domain: 'example.org' },
        ]);
        expect(parseAddressList('undisclosed-recipients:;')).toEqual([]);
        expect(parseAddressList('Team: a@x.com, b@y.com;').map((m) => m.address)).toEqual(['a@x.com', 'b@y.com']);
    });

    it('parses the date formats mailers write', () => {
        expect(parseDate('Thu, 08 Jan 2026 07:22:37 -0800 (PST)')?.time).toBe(Date.UTC(2026, 0, 8, 15, 22, 37));
        expect(parseDate('8 Jan 26 15:22 GMT')?.time).toBe(Date.UTC(2026, 0, 8, 15, 22));
        expect(parseDate('Thu, 8 Jan 2026 10:22:25 EST')?.offset).toBe(-300);
        expect(parseDate('2026-01-08T15:22:37Z')?.time).toBe(Date.UTC(2026, 0, 8, 15, 22, 37));
        expect(parseDate('garbage')).toBeNull();
    });
});

describe('authentication helpers', () => {
    it('parses Authentication-Results with and without an authserv-id', () => {
        const google = parseAuthResults(field('Authentication-Results', 'mx.google.com; dkim=pass header.i=@example.com header.s=s1 header.b=abc; spf=pass (google.com: domain of x@example.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=x@example.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com'));
        expect(google.authservId).toBe('mx.google.com');
        expect(google.results.map((r) => `${r.method}=${r.result}`)).toEqual(['dkim=pass', 'spf=pass', 'dmarc=pass']);
        expect(google.results[2].comment).toBe('p=REJECT sp=REJECT dis=NONE');
    });

    it('falls back to ARC results when the receiver recorded none, and says so', () => {
        const auth = summarizeAuth(
            splitMessage(
                [
                    'ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none; b=abc',
                    'ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass smtp.mailfrom=news.example.com; dmarc=pass action=none header.from=example.com; dkim=pass header.d=example.com; arc=none',
                    'Return-Path: <bounce@news.example.com>',
                    'From: Example <hello@example.com>',
                    'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; h=from:to:subject; bh=x; b=y',
                ].join('\n'),
            ).headers,
        );
        expect(auth.spf).toMatchObject({ verdict: 'pass', domain: 'news.example.com', aligned: true });
        expect(auth.dkimVerdict).toMatchObject({ verdict: 'pass', aligned: true });
        expect(auth.dmarc).toMatchObject({ verdict: 'pass', source: { server: 'mx.microsoft.com', arc: 1 } });
        expect(sourceLabel(auth.dmarc.source)).toBe('mx.microsoft.com (recorded in ARC, hop 1)');
    });

    it("prefers the receiver's own results over ARC", () => {
        const auth = summarizeAuth(
            splitMessage(
                [
                    'Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=example.com',
                    'ARC-Authentication-Results: i=1; mx.google.com; spf=pass smtp.mailfrom=example.com',
                    'From: a@example.com',
                ].join('\n'),
            ).headers,
        );
        expect(auth.spf).toMatchObject({ verdict: 'fail', source: { server: 'mx.example.org', arc: null } });
    });

    it("fills in what no server recorded from the live checks, but keeps what was recorded", () => {
        const auth = summarizeAuth(splitMessage('Received-SPF: Fail (mx.example.org: …) client-ip=192.0.2.1;\nReturn-Path: <b@example.com>\nFrom: a@example.com\n').headers);
        const live = {
            checks: { spf: { result: 'pass', domain: 'example.com', ip: '192.0.2.1' }, dmarc: { found: true, tags: { p: 'reject' } } },
            dkim: [],
            dmarc: { result: 'pass' },
        } as unknown as LiveAuth;
        const merged = withLive(auth, live);
        expect(merged.spf).toMatchObject({ verdict: 'fail', source: { server: 'mx.example.org' } }); // recorded on arrival: kept
        expect(merged.dmarc).toMatchObject({ verdict: 'pass', policy: 'reject', source: { live: true } }); // not recorded: filled in
        expect(sourceLabel(merged.dmarc.source)).toContain('just now');
    });

    it('flags an ARC pass for a DKIM signature the message does not contain, and a DMARC pass that fails now', () => {
        const auth = summarizeAuth(
            splitMessage(
                [
                    'ARC-Authentication-Results: i=1; mx.zohomail360.eu; dkim=pass header.i=victim.fr; spf=pass smtp.mailfrom=bounce@mailer.example.com; dmarc=pass header.from=<info@victim.fr>',
                    'DKIM-Signature: v=1; a=rsa-sha256; d=mailer.example.com; s=s1; h=from; bh=x; b=y',
                    'From: info@victim.fr',
                ].join('\n'),
            ).headers,
        );
        expect(auth.dkimVerdict.domains).toEqual(['victim.fr']); // bare header.i, no "@"
        const live = {
            checks: { spf: { result: 'pass', domain: 'mailer.example.com', ip: '192.0.2.1' }, dmarc: { found: true, tags: { p: 'none' } } },
            dkim: [{ signature: auth.dkim[0], valid: true }],
            dmarc: { result: 'fail' },
        } as unknown as LiveAuth;
        const conflicts = authConflicts(auth, live);
        expect(conflicts.map((c) => [c.method, c.strong])).toEqual([
            ['DKIM', true],
            ['DMARC', true],
        ]);
        expect(conflicts[0].text).toContain('no signature from victim.fr (only from mailer.example.com)');
    });

    it('never calls an unchecked domain aligned', () => {
        const auth = summarizeAuth(splitMessage('Return-Path: <a@example.com>\nFrom: b@example.com\n').headers);
        expect(auth.spf).toMatchObject({ verdict: 'unknown', aligned: false, domainMatches: true });
    });

    it('finds the organizational domain', () => {
        expect(organizationalDomain('mail.news.example.co.uk')).toBe('example.co.uk');
        expect(organizationalDomain('rsend.keymimestate.com')).toBe('keymimestate.com');
    });

    it('decodes Outlook Thread-Index timestamps', () => {
        const decoded = decodeThreadIndex('AQHbYdQ3Ihb7XUhzzkOJ1C7gB0n5Bg==');
        expect(decoded?.replies).toBe(0);
        expect(new Date(decoded!.started!).getUTCFullYear()).toBeGreaterThanOrEqual(2024);
    });
});

describe('look-alike text', () => {
    it('spots Cyrillic letters disguised as Latin, but not real Cyrillic text', () => {
        const fake = checkText('Ѕtоrаgе Support');
        expect(fake).toMatchObject({ mixed: true, reads: 'Storage Support' });
        expect(fake.odd.map((o) => o.looksLike)).toEqual(['S', 'o', 'a', 'e']);
        expect(checkText('Иван Петров').odd).toEqual([]);
        expect(checkText('Café Müller').odd).toEqual([]);
    });

    it('spots styled and invisible characters', () => {
        expect(checkText('𝐒𝐭𝐨𝐫𝐚𝐠𝐞').reads).toBe('Storage');
        expect(checkText('pay\u200Bpal')).toMatchObject({ invisible: true, reads: 'paypal' });
    });

    it('decodes punycode domains', () => {
        expect(decodeDomain('xn--mnchen-3ya.de')).toBe('münchen.de');
        expect(decodeDomain('xn--pypal-4ve.com')).toBe('pаypal.com');
        expect(decodeDomain('example.com')).toBeNull();
    });

    it('checks the sender, reply-to, subject and envelope domains', () => {
        const a = analyze(['From: "Ѕtоrаgе Support" <info@example.fr>', 'Reply-To: "Ѕtоrаgе Support" <x@xn--pypal-4ve.com>', 'Subject: Hello', 'Return-Path: <b@example.fr>'].join('\n'));
        const found = findLookalikes(a);
        expect(found.map((f) => f.where)).toEqual(['From display name and Reply-To display name', 'Reply-To address']);
        expect(found[1]).toMatchObject({ shown: 'x@pаypal.com', punycode: 'xn--pypal-4ve.com' });
    });
});

describe('Outlook .msg files', () => {
    it('lists images shown inside the HTML as files, and shows them in the preview', () => {
        const a = analyze(
            [
                'From: a@sender.test',
                'To: b@example.org',
                'MIME-Version: 1.0',
                'Content-Type: multipart/related; boundary="R"',
                '',
                '--R',
                'Content-Type: text/html; charset="UTF-8"',
                '',
                '<p><img src="cid:0c5372f0-5f5d"></p>',
                '--R',
                'Content-Type: image/png; name="pic.png"',
                'Content-Disposition: inline; filename="pic.png"',
                'Content-ID: <0c5372f0-5f5d>',
                'Content-Transfer-Encoding: base64',
                '',
                'iVBORw0K',
                'GgoAAAAN',
                '--R--',
                '',
            ].join('\n'),
        );
        const parts = leafParts(a.mime!);
        const image = parts.find((p) => p.type === 'image/png')!;
        expect(isAttachment(image)).toBe(false);
        expect(isFile(image)).toBe(true);
        expect(isInline(image)).toBe(true);
        expect(parts.filter(isFile)).toHaveLength(1);
        expect(embedInlineImages(parts[0].text!, parts)).toBe('<p><img src="data:image/png;base64,iVBORw0KGgoAAAAN"></p>');
        expect(embedInlineImages('<img src="cid:missing">', parts)).toBe('<img src="cid:missing">');
    });

    it('unwraps the HTML that Outlook keeps inside an RTF body', () => {
        const BACKSLASH = String.fromCharCode(92);
        const rtf = [
            String.raw`{\rtf1\ansi\ansicpg1252\fromhtml1 \deff0{\fonttbl{\f0\fswiss Arial;}}`,
            String.raw`{\*\htmltag19 <html>}{\*\htmltag3 \par }`,
            String.raw`{\*\htmltag64 <p class="x">}\htmlrtf {\b \htmlrtf0 Caf\'e9 \{ok\} ${BACKSLASH}u8364?5\htmlrtf \par }\htmlrtf0 `,
            String.raw`{\*\mhtmltag84 <img src="image001.png">}{\*\htmltag84 <img src="cid:image001.png">}`,
            String.raw`{\*\htmltag72 </p>}{\*\htmltag27 </html>}}`,
        ].join('\r\n');
        expect(htmlFromRtf(rtf)).toBe('<html>\r\n<p class="x">Café {ok} €5<img src="cid:image001.png"></p></html>');
        expect(htmlFromRtf(String.raw`{\rtf1\ansi\fromtext Plain}`)).toBeNull();
    });

    const msg = (fields: Omit<MsgSource['fields'], 'dataType'>, files: Record<string, Uint8Array | MsgSource> = {}): MsgSource => ({
        fields: { ...fields, dataType: 'msg' },
        content: (a) => {
            const file = files[a.name ?? ''];
            if (!file) throw new Error('no data');
            return file instanceof Uint8Array ? file : new TextEncoder().encode(a.name);
        },
        open: (bytes) => files[new TextDecoder().decode(bytes)] as MsgSource,
        rtf: (compressed) => new TextDecoder().decode(compressed),
    });

    it('puts the headers, both bodies and the attachments back together as MIME', () => {
        const inner = msg({ senderName: 'Bob', senderSmtpAddress: 'bob@example.com', subject: 'Inner', recipients: [{ dataType: 'recipient', name: 'Al', smtpAddress: 'al@example.org', recipType: 'to' }], body: 'Inner body' });
        const rebuilt = msgToEml(
            msg(
                {
                    headers: 'Received: from mx.example.com by mx.example.org; Mon, 5 Jan 2026 10:00:00 +0000\r\nFrom: Ann <ann@example.com>\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative;\r\n\tboundary="original"\r\n\r\n',
                    body: 'Hello\r\nthere',
                    compressedRtf: new TextEncoder().encode(String.raw`{\rtf1\ansi\fromhtml1 {\*\htmltag19 <p>Hello <img src="cid:logo@1"></p>}}`),
                    attachments: [
                        { dataType: 'attachment', name: 'logo.png', fileName: 'logo.png', pidContentId: 'logo@1', attachmentHidden: true },
                        { dataType: 'attachment', name: 'reçu.pdf', fileName: 'reçu.pdf' },
                        { dataType: 'attachment', name: 'Inner', innerMsgContent: true },
                        { dataType: 'attachment', name: 'Linked object' },
                    ],
                },
                { 'logo.png': Uint8Array.of(0x89, 0x50, 0x4e, 0x47), 'reçu.pdf': new TextEncoder().encode('%PDF'), Inner: inner },
            ),
        );
        expect(rebuilt.attachments).toEqual(['logo.png', 'reçu.pdf', 'Inner.msg']);
        expect(rebuilt.skipped).toEqual(['Linked object']);
        expect(rebuilt.source).not.toContain('boundary="original"');

        const a = analyze(rebuilt.source, { bodyRebuilt: true });
        expect(a.bodyRebuilt).toBe(true);
        expect(a.subject).toBe('Hi');
        expect(a.route.hops).toHaveLength(1);
        expect(a.mime?.type).toBe('multipart/mixed');
        const parts = leafParts(a.mime!);
        expect(parts.map((p) => [p.type, p.filename, p.contentId])).toEqual([
            ['text/plain', null, null],
            ['text/html', null, null],
            ['image/png', 'logo.png', 'logo@1'],
            ['application/pdf', 'reçu.pdf', null],
            ['message/rfc822', 'Inner.eml', null],
        ]);
        expect(parts[0].text).toBe('Hello\nthere');
        expect(parts[1].text).toBe('<p>Hello <img src="cid:logo@1"></p>');
        expect(parts[2].size).toBe(4);
        expect(parts[2].disposition).toBe('inline');

        // An attached Outlook item with no internet headers gets them from Outlook's own fields.
        const attached = analyze(parts[4].message!);
        expect(attached.from).toMatchObject({ name: 'Bob', address: 'bob@example.com' });
        expect(attached.to[0]).toMatchObject({ name: 'Al', address: 'al@example.org' });
        expect(attached.subject).toBe('Inner');
        expect(leafParts(attached.mime!)[0].text).toBe('Inner body');
    });

    describe('S/MIME signed messages', () => {
        const received = 'Received: from mx.example.com by mx.example.org; Mon, 5 Jan 2026 10:00:00 +0000\r\nDKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; h=from:subject:content-type;\r\n\tbh=x; b=y\r\nFrom: Ann <ann@example.com>\r\nSubject: Signed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol="application/pkcs7-signature";\r\n\tmicalg=sha-256; boundary="----=_sig"\r\n\r\n';
        const body = '------=_sig\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nHello  there \r\n\r\n------=_sig\r\nContent-Type: application/pkcs7-signature; name="smime.p7s"\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqG\r\n\r\n------=_sig--\r\n';
        const entity = (boundary: string) => `Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256;\r\n\tboundary="${boundary}"\r\n\r\n${body}`;
        const signed = (headers: string, p7m: Uint8Array, messageClass = 'IPM.Note.SMIME.MultipartSigned') =>
            msg({ headers, messageClass, body: 'Hello there', attachments: [{ dataType: 'attachment', name: 'smime.p7m', fileName: 'smime.p7m', attachMimeTag: 'multipart/signed' }] }, { 'smime.p7m': p7m });

        it('uses the signed message Outlook kept, with the headers as received', () => {
            const result = msgToEml(signed(received, new TextEncoder().encode(entity('----=_sig'))));
            expect(result.original).toBe(true);
            expect(result.source).toBe(`${received.replace(/\r\n/g, '\n').trimEnd()}\n\n${body}`);
            const a = analyze(result.source);
            expect(a.mime?.type).toBe('multipart/signed');
            expect(a.message.body).toContain('Hello  there ');
        });

        it("uses the entity's own Content-Type when the received one doesn't match", () => {
            const result = msgToEml(signed(received, new TextEncoder().encode(entity('other'))));
            expect(result.original).toBe(true);
            expect(result.source).not.toContain('----=_sig"');
            expect(result.source).toContain('boundary="other"');
            expect(result.source.split('\n\n')[0].match(/^content-type:/gim)).toHaveLength(1);
        });

        it('rebuilds opaque-signed and encrypted messages as before', () => {
            const result = msgToEml(signed(received, Uint8Array.of(0x30, 0x80, 0x06, 0x09), 'IPM.Note.SMIME'));
            expect(result.original).toBe(false);
            expect(result.attachments).toEqual(['smime.p7m']);
        });
    });

    it('checks DKIM signatures covering Content-Type against the headers as received', async () => {
        // Signed with the RFC 8463 example key, over a Content-Type the rebuild replaces.
        const b64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
        const seed = Uint8Array.from(atob('nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A='), (c) => c.charCodeAt(0));
        const pkcs8 = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...seed);
        const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
        const fields = ['From: Ann <ann@football.example.com>', 'Subject: Hi', 'Content-Type: multipart/alternative;\r\n\tboundary="original"'];
        const body = '--original\r\nContent-Type: text/plain\r\n\r\nHello\r\n--original--\r\n';
        const bh = b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalizeBody(body, 'relaxed'))));
        const unsigned = `DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=football.example.com; s=brisbane; h=from:subject:content-type; bh=${bh}; b=`;
        const data = fields.map((f) => canonicalizeHeader(f, 'relaxed') + '\r\n').join('') + canonicalizeHeader(unsigned, 'relaxed');
        const b = b64(await crypto.subtle.sign('Ed25519', privateKey, await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data))));
        const receivedHeaders = [`${unsigned}${b}`, ...fields, 'MIME-Version: 1.0'].join('\r\n') + '\r\n\r\n';

        const rebuilt = msgToEml(msg({ headers: receivedHeaders, body: 'Hello' }));
        const key = { publicKey: '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', keyType: 'ed25519' };
        const asRebuilt = analyze(rebuilt.source, { bodyRebuilt: true });
        expect(await verifyDkim(asRebuilt.auth.dkim[0], asRebuilt.dkimHeaders, null, key)).toMatchObject({ signatureOk: false });

        const a = analyze(rebuilt.source, { bodyRebuilt: true, receivedHeaders });
        expect(a.mime?.type).toBe('text/plain');
        expect(await verifyDkim(a.auth.dkim[0], a.dkimHeaders, null, key)).toMatchObject({ signatureOk: true });
    });

    it("doesn't hold a rebuilt body against the DKIM signature", async () => {
        const [signature] = summarizeAuth(splitMessage(rfc8463).headers).dkim;
        const result = await verifyDkim(signature, [], null, { publicKey: null, keyType: 'rsa' }, 'Rebuilt from Outlook.');
        expect(result).toMatchObject({ bodyHashOk: null, bodyNote: 'Rebuilt from Outlook.' });
    });
});

describe('link redirects', () => {
    it('finds where protection and tracking wrappers really go', () => {
        expect(unwrapLink('https://linkprotect.cudasvc.com/url?a=http%3a%2f%2fwww.erie.pa.us&c=E,1,-zqw773r9ZVhpkuRuuxn-5kOG8risz5ZtVMKJ9GxVa-o3V_XNe5gfg1BlPSN7UYmyBxuuddn18AuhBFYjmHPxkzaKmqQUUUzINxZvYb3OlF4vEP3EQ,,&typo=1')).toBe('http://www.erie.pa.us');
        expect(unwrapLink('https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2Fpay%3Fid%3D1&data=05%7C01&reserved=0')).toBe('https://example.com/pay?id=1');
        expect(unwrapLink('https://urldefense.proofpoint.com/v2/url?u=https-3A__example.com_path-3Fa-3D1&d=DwMF&c=x')).toBe('https://example.com/path?a=1');
        expect(unwrapLink('https://urldefense.com/v3/__https://example.com/login__;!!ABC123$')).toBe('https://example.com/login');
        expect(unwrapLink('https://www.google.com/url?q=https://example.org/&sa=D')).toBe('https://example.org/');
        expect(unwrapLink('https://secure-web.cisco.com/1fsxLZPSmqao-9uKNWIga951q/https%3A%2F%2Fexample.com%2Flogin%3Fa%3D1')).toBe('https://example.com/login?a=1');
        // EdgePilot around Cisco Secure Email around the real address
        expect(
            unwrapLink(
                'https://link.edgepilot.com/x/8NsUTjmIfw0Wm4JVSgJnU_g?u=https://secure-web.cisco.com/1fsxLZPSmqao-9uKNWIga951qb23Wu0cCQKAwBPKBtWqynXk1WY90LpyoVJ8VvbHVqOgHdnpzVWECj7UXhOEe2zA9t_rkyeviYwYCI7jkn01VCQoZReus3HBy5wZ63j7LRW8GfuAmzKj5oIA_5qkxYVnzYbKkuiES3yhrVGCtqG1JLpDsDG3YcjdObuSz9vvbTUHkrF5R48BQTo_CxYvbggtvDfiPebRxFGvAQt7UUpkD0O7M7Lb8zTeOyqxiSWbZ4-e4Wl90jMF057uk01GkSM0oA0Gqd66Ix09v1vyoH9ObfZH39bA6rXh0zjaXgRM5/https%253A%252F%252Fbtservers.co.in%252F%252Fwp-admin',
            ),
        ).toBe('https://btservers.co.in//wp-admin');
        // Each step is kept, not just the last
        expect(
            unwrapChain(
                'https://link.edgepilot.com/x/8NsUTjmIfw0Wm4JVSgJnU_g?u=https://secure-web.cisco.com/1fsxLZPSmqao/https%253A%252F%252Fbtservers.co.in%252F%252Fwp-admin',
            ),
        ).toEqual(['https://secure-web.cisco.com/1fsxLZPSmqao/https%3A%2F%2Fbtservers.co.in%2F%2Fwp-admin', 'https://btservers.co.in//wp-admin']);
        expect(unwrapChain('https://example.com/page?id=5')).toEqual([]);
        // Base64 destinations (home-made trackers)
        expect(unwrapLink('https://tjsfqfkheqlibflhwyhy.supabase.co/functions/v1/track/click?s=818f0878-acde-4475-8412-ad0097eea25d&u=aHR0cHM6Ly9zYS1jeWJlci5jb20')).toBe('https://sa-cyber.com');
        expect(unwrapLink('https://tjsfqfkheqlibflhwyhy.supabase.co/functions/v1/track/click?s=818f0878-acde-4475-8412-ad0097eea25d&u=aHR0cHM6Ly9zb3NhYXJ2ZWxvLmNvbQ')).toBe('https://sosaarvelo.com');
        expect(unwrapLink('https://track.example.com/c?url=aHR0cHM6Ly9leGFtcGxlLm9yZy9hP2I9MQ==')).toBe('https://example.org/a?b=1');
        // Base64 that isn't a web address is left alone
        expect(unwrapLink('https://track.example.com/c?u=aGVsbG8gd29ybGQ')).toBeNull();
        expect(unwrapLink('https://track.example.com/c?u=12345678')).toBeNull();
        expect(unwrapLink('https://vwbrw9dy.r.us-east-1.awstrack.me/L0/https:%2F%2Fawsworkshop.io%2Feks%2Fsaas%3Ftrk=ac0635b0-d034-40d7-bb5a-68e7d8058160%26sc_channel=el/2/010001a1a2706a15-a964f547-9239-4d3f-ab3b-09f8def0cb78-000000/yQI88k2cji1KlOVOF3o9HGa4Ahg=473')).toBe('https://awsworkshop.io/eks/saas?trk=ac0635b0-d034-40d7-bb5a-68e7d8058160&sc_channel=el');
        expect(unwrapLink('https://icx.adobe.com/api/mailings/click/PMRGSZBCHIZTEOBUGY3TIMRMEJ2XE3BCHIRGQ5DUOBZTULZPNFRXQLTBMRXWEZJOMNXW2L3DF5QWWYLONNZWQYLEMFSG6YTFFVRW63JCFQRG64THEI5CEYTDMM4DANDGG4WTCZJUMUWTIYTGG4WWEZBSGUWTCYTGGRQTQOBUMIYDMZJCFQRHMZLSONUW63RCHIRDIIRMEJZWSZZCHIRFUQLIJJ2FO2LTGUZVCTJNMN4UYZ2LI5QXAT3XNV4VUNRNGVLXG4CBOVDGE2JQIVVDMX2JHURH2===')).toBe('https://icx.adobe.com/c/akankshadadobe-com');
        expect(unwrapLink('https://icx.adobe.com/api/mailings/click/PMRGSZBCHIZTEOBUGY3TIMRMEJ2XE3BCHIRHIZLMHIUDIMBYFESTEMBWG42S2MZSGAZCELBCN5ZGOIR2EJRGGYZYGA2GMNZNGFSTIZJNGRRGMNZNMJSDENJNGFRGMNDBHA4DIYRQGZSSELBCOZSXE43JN5XCEORCGQRCYITTNFTSEORCOVVVESLMIE2U4RCMK53GW53ZL55HOULHN5TTI2DYOVWWO2DUNY2VMODDNNTGUOD2M5MWGPJCPU======')).toBe('tel:(408)%20675-3202');
        expect(unwrapLink('https://icx.adobe.com/api/mailings/click/PMRGSZBCHIZTEOBUGY3TIMRMEJ2XE3BCHIRG2YLJNR2G6OTBNNQW423TNBQWIQDBMRXWEZJOMNXW2IRMEJXXEZZCHIRGEY3DHAYDIZRXFUYWKNDFFU2GEZRXFVRGIMRVFUYWEZRUME4DQNDCGA3GKIRMEJ3GK4TTNFXW4IR2EI2CELBCONUWOIR2EI2DSOLEMRUWETZVJNXWK5ZYPJMTMY3FKVDEGYTSN5EWGNSDLB4EERKXOZQWWTCGINCDCRJ5EJ6Q====')).toBe('mailto:akankshad@adobe.com');
        // Adobe around Safe Links
        expect(unwrapLink('https://icx.adobe.com/api/mailings/click/PMRGSZBCHIZTEOBUGY3TIMRMEJ2XE3BCHIRGQ5DUOBZTULZPNZQW2MBUFZZWCZTFNRUW423TFZYHE33UMVRXI2LPNYXG65LUNRXW62ZOMNXW2LZ7OVZGYPLIOR2HA4ZFGNASKMSGEUZEM2LDPAXGCZDPMJSS4Y3PNUSTERTDEUZEMYLLMFXGW43IMFSGCZDPMJSS2Y3PNVOHKMBQGI3GIYLUME6TANJFG5BTAMRFG5BWC23BNZVXG2DBMQSTIMDBMRXWEZJOMNXW2JJXINRTQOJTGIYDEZRRGNQTMNDCGU4DKNRRGQYDQZDGGA4WMMZZMJRGCJJXINTGCN3CGFRDKYJXMIZTINBTHA3TSNDBMVSDEYZRG44GIZLDMVSTCJJXIMYCKN2DGASTOQZWGM4TENBQGYYTIMBWGM2TINJWHA3SKN2DKVXGW3TPO5XCKN2DKRLUM4DCI5NHGYRTMQ4GK6KKIZRFQQRQMVKTC2DDI5VWST3OKJ4WIV2VONEWYWLJJ5UUS52MNJAXKTKEIF3U2Q2JONEWYQLJJ5UUUWDBK42HUTLJJFZUS22GJ5EWU33JKRLUM4DCINEXGSLMMRKUS2TPPFTFCJJTIQSTGRBFG5BTAJJXIMSTOQZFG5BVY5JQGAZDM43EMF2GCPLTNRDFOYTGGZ3HSJJSIJZWM2KUJJLDKVBRPI4EI5TQKVTTQS2UOJKGOZTEEUZEEY2NOESTERRFGJDDOUDTEUZUIXDVGAYDENTSMVZWK4TWMVSD2MBCFQRG64THEI5CEYTDMM4DANDGG4WTCZJUMUWTIYTGG4WWEZBSGUWTCYTGGRQTQOBUMIYDMZJCFQRHMZLSONUW63RCHIRDIIRMEJZWSZZCHIRE44LNOZWTOODPM5WG6MLRGYYU4U2NM52GWTDGKQ3XINS7NZDUM2CTG5CXGSTNINTE6TSNHURH2===')).toBe('https://icx.adobe.com/c/akankshadadobe-com');
        expect(unwrapLink('https://adobe.com.example.com/api/mailings/click/PMRGSZBCHIZTEOBUGY3TIMRMEJ2XE3BCHIRGQ5DUOBZTULZPNFRXQLTBMRXWEZJOMNXW2L3DF5QWWYLONNZWQYLEMFSG6YTFFVRW63JCFQRG64THEI5CEYTDMM4DANDGG4WTCZJUMUWTIYTGG4WWEZBSGUWTCYTGGRQTQOBUMIYDMZJCFQRHMZLSONUW63RCHIRDIIRMEJZWSZZCHIRFUQLIJJ2FO2LTGUZVCTJNMN4UYZ2LI5QXAT3XNV4VUNRNGVLXG4CBOVDGE2JQIVVDMX2JHURH2===')).toBeNull();
        // turboSMTP keeps the destination server-side: the token only decodes to ids
        expect(unwrapLink('https://serversmtpurl.com/tracking-dkhzA/qaR9ZwVmAQN2ZwH3AmL5BGZkAGpkZvM5qzS4qaR9ZQbjDt')).toBeNull();
        expect(decodeTracking('https://serversmtpurl.com/tracking-dkhzA/qaR9ZwVmAQN2ZwH3AmL5BGZkAGpkZvM5qzS4qaR9ZQbjDt')).toEqual({ service: 'turboSMTP', text: 'id=2234062577699315712&linkid=0:0O' });
        expect(decodeTracking('https://serversmtpurl.com/tracking-dkhzA/qaR9ZwVmAQN3ZmLmBGDmZmplZmxjAPM5qzS4qaR9ZQbkJt')).toEqual({ service: 'turboSMTP', text: 'id=2234073639433723904&linkid=0:1M' });
        expect(decodeTracking('https://serversmtpurl.com.example.com/tracking-dkhzA/qaR9ZwVmAQN2ZwH3AmL5BGZkAGpkZvM5qzS4qaR9ZQbjDt')).toBeNull();
        expect(decodeTracking('https://example.com/')).toBeNull();
        // Only Amazon's own domain gets this reading
        expect(unwrapLink('https://awstrack.me.example.com/L0/https:%2F%2Fexample.org%2F/2/x/y')).toBeNull();
        // Safe Links around Proofpoint
        const inner = 'https://urldefense.com/v3/__https://example.net/__;!!x$';
        expect(unwrapLink(`https://eur01.safelinks.protection.outlook.com/?url=${encodeURIComponent(inner)}`)).toBe('https://example.net/');
        expect(unwrapLink('https://example.com/page?id=5')).toBeNull();
    });
});

describe('tokenizeHtml', () => {
    it('splits tags, attributes, comments and entities without losing text', async () => {
        const { tokenizeHtml } = await import('./highlight');
        const src = '<!doctype html><!-- hi --><a href="x>y" data-x=1 hidden>Tom &amp; Jerry</a><br/> 1 < 2';
        const tokens = tokenizeHtml(src);
        expect(tokens.map((t) => t.text).join('')).toBe(src);
        expect(tokens.filter((t) => t.kind === 'tag').map((t) => t.text)).toEqual(['a', 'a', 'br']);
        expect(tokens.filter((t) => t.kind === 'attr').map((t) => t.text)).toEqual(['href', 'data-x', 'hidden']);
        expect(tokens.filter((t) => t.kind === 'value').map((t) => t.text)).toEqual(['"x>y"', '1']);
        expect(tokens.find((t) => t.kind === 'entity')?.text).toBe('&amp;');
        expect(tokens.find((t) => t.kind === 'comment')?.text).toBe('<!-- hi -->');
    });
});

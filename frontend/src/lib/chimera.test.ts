import { describe, expect, it } from 'vitest';
import { chimeraAddress, offerFile } from './chimera';

describe('.chimera hand-over', () => {
    it('is offered only for an address on this origin', () => {
        const page = 'https://www.mariani.life/janus/';
        expect(chimeraAddress('/chimera/', page)?.href).toBe('https://www.mariani.life/chimera/');
        expect(chimeraAddress('https://www.mariani.life/chimera/', page)?.href).toBe('https://www.mariani.life/chimera/');
        expect(chimeraAddress('https://mariani.life/chimera/', page)).toBeNull();
        expect(chimeraAddress('', page)).toBeNull();
        expect(chimeraAddress(undefined, page)).toBeNull();
        expect(chimeraAddress('https://', page)).toBeNull();
    });

    it('sends the file once the other tab is ready, and stops once it has it', async () => {
        const bytes = new Uint8Array([0, 255, 13, 10]);
        offerFile('test', new File([bytes], 'reçu.pdf'));
        const tab = new BroadcastChannel('chimera-open:test');
        try {
            const replies: { type: string; file: File }[] = [];
            const next = () =>
                new Promise<{ type: string; file: File }>((resolve) => {
                    tab.onmessage = ({ data }) => {
                        replies.push(data);
                        resolve(data);
                    };
                });
            const reply = next();
            tab.postMessage({ type: 'ready' });
            const { type, file } = await reply;
            expect(type).toBe('file');
            expect(new Uint8Array(await file.arrayBuffer())).toEqual(bytes);

            tab.postMessage({ type: 'received' });
            tab.postMessage({ type: 'ready' });
            await new Promise((resolve) => setTimeout(resolve, 50));
            expect(replies).toHaveLength(1);
        } finally {
            tab.close();
        }
    });
});

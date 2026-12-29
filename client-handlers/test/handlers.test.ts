import { test } from 'node:test';
import assert from 'node:assert/strict';
import StickProtocolHandlers, { IdentityChangedError, PENDING_VERDICT_TTL_MS, StickProtocolHandlersError } from '../src/StickProtocolHandlers';

const STICK_ID = '5a71cdda-77d0-40ab-b232-2898880625620';
const USER = 'c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5a';
const OTHER = '9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';

type Call = { method: 'get' | 'post'; url: string; body?: any; config?: any };

/** An axios stand-in that records calls and answers from a script keyed by path. */
function fakeAxios(answers: { [path: string]: (call: Call) => any }) {
    const calls: Call[] = [];
    const respond = (call: Call) => {
        const path = call.url.replace('https://example.test', '');
        const answer = answers[path];
        if (!answer) throw new Error('unexpected request ' + path);
        const result = answer(call);
        if (result instanceof Error) throw result;
        return Promise.resolve({ data: result });
    };
    return {
        calls,
        get: (url: string, config: any) => { const call: Call = { method: 'get', url, config }; calls.push(call); return respond(call); },
        post: (url: string, body: any, config: any) => { const call: Call = { method: 'post', url, body, config }; calls.push(call); return respond(call); },
    };
}

function fakeProtocol(overrides: Partial<Record<string, any>> = {}) {
    const log: string[] = [];
    const protocol: any = {
        log,
        initPairwiseSession: async () => { log.push('initPairwiseSession'); return true; },
        getSenderKey: async () => 'sender-key-cipher',
        createStickySession: async () => ({ id: 7, key: 'own-key' }),
        sessionExists: async () => false,
        reinitMyStickySession: async () => { log.push('reinitMyStickySession'); return true; },
        initStickySession: async () => { log.push('initStickySession'); },
        pairwiseSessionExists: async () => false,
        generatePreKeys: async () => [{ id: 1 }],
        getChainStep: async () => 2,
        ratchetChain: async () => { log.push('ratchetChain'); },
        refreshSignedPreKey: async () => null,
        refreshIdentityKey: async () => null,
        commitIdentityKeyRotation: async () => { log.push('commitIdentityKeyRotation'); return true; },
        trustIdentity: async (userId: string, chain: any[], prior?: any[]) => { log.push(`trustIdentity:${userId}:${chain.map((c) => c.public).join(',')}${prior && prior.length ? '|prior:' + prior.map((k) => k.public).join(',') : ''}`); return 'trusted'; },
        acceptIdentity: async (userId: string) => { log.push(`acceptIdentity:${userId}`); return true; },
        pendingIdentityChanges: async () => [],
        trustedIdentity: async () => null,
        initStandardGroupSession: async () => { log.push('initStandardGroupSession'); },
        ...overrides,
    };
    return protocol;
}

function handlers(axios: any, protocol: any, extra: Record<string, any> = {}) {
    return new StickProtocolHandlers(protocol, { axios, userId: USER, userOneTimeId: 'otid', URL: 'https://example.test', token: 'Token t', ...extra });
}

const bundle = (preKeyId?: number): any => ({ identityKeyId: 3, identityKey: 'ik', signedPreKey: 'spk', signature: 'sig', signedPreKeyId: 1, localId: 5, userId: OTHER, ...(preKeyId === undefined ? {} : { preKeyId, preKey: 'pk' }) });

test('bundle fetches carry the stick id, as a body field and as a query parameter', async () => {
    const axios = fakeAxios({
        '/api/fetch-pkbs/': () => ({ bundles: { [OTHER]: bundle(11), [USER]: bundle(12) }, usersId: [OTHER, USER] }),
        '/api/upload-sks/': () => ({ success: true }),
        '/api/fetch-pkb/': () => bundle(13),
        '/api/upload-sk/': () => ({}),
    });
    const sph = handlers(axios, fakeProtocol());
    await sph.uploadSenderKeys(STICK_ID, [OTHER, USER]);
    assert.equal(axios.calls[0].body.stickId, STICK_ID);
    const upload = axios.calls[1].body;
    assert.deepEqual(upload.usersId, [OTHER, USER]);
    assert.equal(upload.keys[OTHER].forUser, OTHER);
    assert.equal(upload.keys[OTHER].preKeyId, 11);
    assert.equal(upload.keys[USER].preKeyId, 12);
    assert.equal(upload.keys[USER].stickId, STICK_ID);

    await sph.uploadPendingKey(OTHER, STICK_ID, 'user');
    const fetch = axios.calls[2];
    assert.equal(fetch.method, 'get');
    assert.deepEqual(fetch.config.params, { id: OTHER, isSticky: true, stickId: STICK_ID });
    assert.equal(fetch.config.headers.Authorization, 'Token t');
    assert.equal(axios.calls[3].url, 'https://example.test/api/upload-sk/');
});

test('pending key upload decides by the explicit kind, with the length heuristic only as fallback', async () => {
    const axios = fakeAxios({ '/api/fetch-pkb/': () => bundle(1), '/api/upload-sk/': () => ({}) });
    const sph = handlers(axios, fakeProtocol());
    await sph.uploadPendingKey('short-id', STICK_ID, 'user');
    assert.equal(axios.calls.filter((c) => c.url.endsWith('/api/upload-sk/')).length, 1, 'explicit user kind uploads');
    const before = axios.calls.length;
    await sph.uploadPendingKey(OTHER, STICK_ID, 'oneTime');
    assert.equal(axios.calls.length, before, 'explicit one-time kind makes no request at all');
    await sph.uploadPendingKey(OTHER, STICK_ID);
    assert.equal(axios.calls.filter((c) => c.url.endsWith('/api/upload-sk/')).length, 2, 'fallback: 36 characters is a user');
});

test('canDecrypt clears the pending flag on every outcome except a genuinely pending key', async () => {
    const flags: { [key: string]: boolean } = {};
    let answer: any = { partyExists: true };
    const axios = fakeAxios({ '/api/fetch-sk/': () => answer });
    const sph = handlers(axios, fakeProtocol());
    const callbacks = { success: 0, pending: 0 };
    const run = () => sph.canDecrypt('post', STICK_ID, OTHER, flags, () => callbacks.success++, () => callbacks.pending++);

    // Pending: the owner is asked; the flag stays set and a repeat does not ask again.
    assert.deepEqual(await run(), { canDecrypt: false, partyExists: true });
    assert.equal(flags[STICK_ID + OTHER], true);
    assert.deepEqual(await run(), { canDecrypt: false, partyExists: true });
    assert.equal(axios.calls.length, 1);
    assert.equal(callbacks.pending, 2);

    // The owner uploaded: the listener clears the flag and the next call installs the key.
    sph.senderKeyReceived(flags, STICK_ID, OTHER);
    answer = { partyExists: true, senderKey: { key: 'k', identityKeyId: 3 } };
    assert.deepEqual(await run(), { canDecrypt: true, partyExists: true });
    assert.equal(flags[STICK_ID + OTHER], false);
    assert.equal(callbacks.success, 1);

    // The party is gone: the flag is cleared.
    answer = { partyExists: false };
    assert.deepEqual(await run(), { canDecrypt: false, partyExists: false });
    assert.equal(flags[STICK_ID + OTHER], false);

    // The request failed: the flag is cleared and the error surfaces.
    answer = new Error('network');
    await assert.rejects(run, /network/);
    assert.equal(flags[STICK_ID + OTHER], false);

    // A malformed answer is a typed error, not a TypeError on undefined.
    answer = { partyExists: true, senderKey: { identityKeyId: 'three' } };
    await assert.rejects(run, (error: any) => error instanceof StickProtocolHandlersError && /senderKey\.key/.test(error.message));
    assert.equal(flags[STICK_ID + OTHER], false);

    // Only an absent or null senderKey means pending: other falsy values, a non-object, or a partyExists that is not
    // a boolean are typed errors, and none of them leaves the flag set.
    for (const bad of [
        { partyExists: true, senderKey: '' },
        { partyExists: true, senderKey: false },
        { partyExists: true, senderKey: 'k' },
        { partyExists: 'true', senderKey: null },
        { senderKey: null },
        {},
    ]) {
        answer = bad;
        await assert.rejects(run, (error: any) => error instanceof StickProtocolHandlersError && error.endpoint === 'fetch-sk');
        assert.equal(flags[STICK_ID + OTHER], false, JSON.stringify(bad));
    }
    answer = { partyExists: true, senderKey: null };
    assert.deepEqual(await run(), { canDecrypt: false, partyExists: true });
    assert.equal(flags[STICK_ID + OTHER], true, 'null is pending');
});

test('own sender key is re-established with the stick id attached', async () => {
    const flags: { [key: string]: boolean } = {};
    const protocol = fakeProtocol({ reinitMyStickySession: async (_user: string, key: any) => { protocol.received = key; return true; } });
    const axios = fakeAxios({ '/api/fetch-sk/': () => ({ partyExists: true, senderKey: { id: 7, key: 'k', identityKeyId: 3, step: 4 } }) });
    const sph = handlers(axios, protocol);
    assert.deepEqual(await sph.canDecrypt('post', STICK_ID, USER, flags, () => {}, () => {}), { canDecrypt: true, partyExists: true });
    assert.deepEqual(protocol.received, { id: 7, key: 'k', identityKeyId: 3, step: 4, stickId: STICK_ID }, 'only what the native library reads');
});

test('own sender key without the chain fields the native library restores from is a typed error', async () => {
    const protocol = fakeProtocol({ reinitMyStickySession: async () => { protocol.log.push('reinitMyStickySession'); return true; } });
    let answer: any;
    const axios = fakeAxios({ '/api/fetch-sk/': () => answer });
    const sph = handlers(axios, protocol);
    for (const [senderKey, field] of [
        [{ key: 'k', identityKeyId: 3, step: 4 }, 'senderKey.id'],
        [{ id: 7, key: 'k', identityKeyId: 3 }, 'senderKey.step'],
        [{ id: '7', key: 'k', identityKeyId: 3, step: 4 }, 'senderKey.id'],
    ] as const) {
        const flags: { [key: string]: boolean } = {};
        answer = { partyExists: true, senderKey };
        await assert.rejects(
            () => sph.canDecrypt('post', STICK_ID, USER, flags, () => {}, () => {}),
            (e: any) => e instanceof StickProtocolHandlersError && e.field === field
        );
        assert.equal(flags[STICK_ID + USER], false);
    }
    assert.ok(!protocol.log.includes('reinitMyStickySession'), 'the native library is not called with a malformed key');
    // Another member's key has no chain fields and is installed as before.
    answer = { partyExists: true, senderKey: { key: 'k', identityKeyId: 3 } };
    assert.deepEqual(await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {}), { canDecrypt: true, partyExists: true });
    assert.ok(protocol.log.includes('initStickySession'));
});

test('malformed server responses are reported as typed errors', async () => {
    const sph = handlers(fakeAxios({
        '/api/fetch-pkbs/': () => ({ bundles: 'nope', usersId: [OTHER] }),
        '/api/fetch-uploaded-sks/': () => ({ stickId: 42 }),
        '/api/fetch-pkb/': () => { const b = bundle(1); delete b.identityKey; return b; },
    }), fakeProtocol());
    await assert.rejects(() => sph.uploadSenderKeys(STICK_ID, [OTHER]), (e: any) => e instanceof StickProtocolHandlersError && e.endpoint === 'fetch-pkbs' && e.field === 'bundles');
    await assert.rejects(() => sph.getStickId([], [], false, 'self'), (e: any) => e instanceof StickProtocolHandlersError && e.field === 'stickId');
    await assert.rejects(() => sph.checkPairwiseSession(OTHER, 'otid-2'), (e: any) => e instanceof StickProtocolHandlersError && /identityKey$/.test(e.field));
});

test('a bundle is checked for everything the native library reads from it', async () => {
    let answer: any;
    const axios = fakeAxios({ '/api/fetch-pkb/': () => answer });
    const protocol = fakeProtocol({ initPairwiseSession: async (b: any) => { protocol.bundle = b; return true; } });
    const sph = handlers(axios, protocol);
    const rejects = (field: RegExp) => assert.rejects(() => sph.checkPairwiseSession(OTHER, 'otid'), (e: any) => e instanceof StickProtocolHandlersError && field.test(e.field));
    answer = { ...bundle(1), localId: '5' }; await rejects(/localId$/);
    answer = { ...bundle(1), signedPreKeyId: undefined }; await rejects(/signedPreKeyId$/);
    answer = { ...bundle(), preKeyId: 4 }; await rejects(/preKey$/);                 // id without the key
    answer = { ...bundle(), preKey: 'pk' }; await rejects(/preKeyId$/);              // key without the id
    answer = { ...bundle(), preKeyId: null, preKey: null };                          // exhausted pool, spelled with nulls
    await sph.checkPairwiseSession(OTHER, 'otid');
    assert.equal('preKeyId' in protocol.bundle, false);
    assert.equal(protocol.bundle.userId, 'otid', 'pairwise sessions of standard groups are addressed by one-time id');
});

test('getStickId accepts the party types the server knows, with null member lists', async () => {
    const axios = fakeAxios({ '/api/fetch-uploaded-sks/': () => ({ stickId: STICK_ID, partyId: 'p' }) });
    const sph = handlers(axios, fakeProtocol());
    const result = await sph.getStickId(null, null, true, 'individual');
    assert.deepEqual(axios.calls[0].body, { groupsIds: [], connectionsIds: [], isSticky: true, isProfile: true, type: 'individual' });
    assert.deepEqual(result, { partyId: 'p', stickId: STICK_ID, groupsIds: [], connectionsIds: [] });
    await sph.getStickId([{ id: 'g1' }], null, false, 'group');
    assert.deepEqual(axios.calls[1].body.groupsIds, ['g1']);
    await sph.getStickId(null, [OTHER, { id: USER }], true, 'multi');
    assert.deepEqual(axios.calls[2].body.connectionsIds, [OTHER, USER, USER]);
    await assert.rejects(() => sph.getStickId(null, null, false, 'group'), (e: any) => e instanceof StickProtocolHandlersError && e.field === 'groups');
});

test('a native result that is not a key is a typed error and nothing is uploaded', async () => {
    const axios = fakeAxios({
        '/api/fetch-pkbs/': () => ({ bundles: { [USER]: bundle(12) }, usersId: [USER] }),
        '/api/upload-sks/': () => ({ success: true }),
        '/api/fetch-standard-sks/': () => ({ senderKeys: { otid2: { not: 'a string' } } }),
    });
    const sph = handlers(axios, fakeProtocol({ createStickySession: async () => null }));
    await assert.rejects(() => sph.uploadSenderKeys(STICK_ID, [USER]), (e: any) => e instanceof StickProtocolHandlersError && e.endpoint === 'createStickySession');
    assert.equal(axios.calls.filter((c) => c.url.endsWith('/api/upload-sks/')).length, 0);
    await assert.rejects(() => sph.fetchStandardSenderKey(STICK_ID, 'g', 'otid2'), (e: any) => e instanceof StickProtocolHandlersError && e.endpoint === 'fetch-standard-sks');
});

test('a standard sender key the native library could not produce is a typed error and nothing is uploaded', async () => {
    const axios = fakeAxios({
        '/api/fetch-standard-sks/': () => ({ senderKeys: {} }),
        '/api/fetch-uploaded-sks/': () => ({ members: { otid2: { exists: false } } }),
        '/api/upload-standard-sks/': () => ({}),
    });
    const sph = handlers(axios, fakeProtocol({ pairwiseSessionExists: async () => true, getSenderKey: async () => null }));
    await assert.rejects(
        () => sph.checkStandardSessionKeys('g', 'g', [{ id: OTHER, oneTimeId: 'otid2' }]),
        (e: any) => e instanceof StickProtocolHandlersError && e.endpoint === 'getSenderKey'
    );
    assert.equal(axios.calls.filter((c) => c.url.endsWith('/api/upload-standard-sks/')).length, 0);
});

test('getActiveStickId reports a missing session instead of throwing', async () => {
    const notFound: any = new Error('Request failed with status code 404');
    notFound.response = { status: 404 };
    let answer: any = notFound;
    const axios = fakeAxios({ '/api/get-active-stick-id/': () => answer });
    const sph = handlers(axios, fakeProtocol());
    assert.deepEqual(await sph.getActiveStickId('party'), { exists: false, stickId: null, step: 0 });
    answer = { exists: true, stickId: STICK_ID, step: 3 };
    assert.deepEqual(await sph.getActiveStickId('party'), { exists: true, stickId: STICK_ID, step: 3 });
    answer = { stickId: STICK_ID };
    assert.deepEqual(await sph.getActiveStickId('party'), { exists: true, stickId: STICK_ID, step: 0 });
    const boom: any = new Error('Request failed with status code 500');
    boom.response = { status: 500 };
    answer = boom;
    await assert.rejects(() => sph.getActiveStickId('party'), /500/);
});

test('getStickId uploads missing sender keys and syncs the chain forward only', async () => {
    const protocol = fakeProtocol({ getChainStep: async () => 2 });
    const axios = fakeAxios({
        '/api/fetch-uploaded-sks/': () => ({ stickId: STICK_ID, partyId: 'p', bundlesToFetch: [OTHER], step: 5 }),
        '/api/fetch-pkbs/': () => ({ bundles: { [OTHER]: bundle(1) }, usersId: [OTHER] }),
        '/api/upload-sks/': () => ({ success: true }),
    });
    const sph = handlers(axios, protocol);
    const result = await sph.getStickId([], [OTHER], false, 'multi');
    assert.equal(result.stickId, STICK_ID);
    assert.deepEqual(result.connectionsIds, [OTHER]);
    assert.ok(protocol.log.includes('ratchetChain'));
    assert.equal(axios.calls[0].body.isSticky, true);
});

test('a standard sender key is uploaded with the identity key the session was built against, when the library knows it', async () => {
    const protocol = fakeProtocol({
        pairwiseSessionExists: async () => true,
        sessionExists: async () => true,
        getRemoteIdentityKey: async (oneTimeId: string) => {
            if (oneTimeId === 'otid-b') return 'BQ==';
            if (oneTimeId === 'otid-c') return null;
            throw new Error('native failure');
        },
    });
    const axios = fakeAxios({
        '/api/fetch-uploaded-sks/': () => ({ members: {} }),
        '/api/upload-standard-sks/': () => ({}),
    });
    const sph = handlers(axios, protocol);
    await sph.checkStandardSessionKeys('g1', 'g1', [{ id: 'b', oneTimeId: 'otid-b' }, { id: 'c', oneTimeId: 'otid-c' }, { id: 'd', oneTimeId: 'otid-d' }]);
    const upload = axios.calls.find((c) => c.url.endsWith('/api/upload-standard-sks/'))!;
    assert.deepEqual(upload.body.keysToUpload['otid-b'], { key: 'sender-key-cipher', identityKeyPublic: 'BQ==' });
    assert.equal(upload.body.keysToUpload['otid-c'], 'sender-key-cipher', 'no session record to read: the bare key, as before');
    assert.equal(upload.body.keysToUpload['otid-d'], 'sender-key-cipher', 'a failing lookup does not stop the upload');
});

test('a fetched standard sender key is opened with the identity key the server names, or the active one', async () => {
    const opened: any[] = [];
    const protocol = fakeProtocol({
        pairwiseSessionExists: async () => true,
        sessionExists: async () => false,
        initStandardGroupSession: async (...args: any[]) => { opened.push(args); },
    });
    const axios = fakeAxios({
        '/api/fetch-standard-sks/': () => ({ senderKeys: { 'otid-b': 'kb', 'otid-c': 'kc', 'otid-d': null }, identityKeyIds: { 'otid-b': 4, 'otid-c': null } }),
        '/api/fetch-uploaded-sks/': () => ({ members: { 'otid-b': { exists: true }, 'otid-c': { exists: true }, 'otid-d': { exists: true } } }),
    });
    const sph = handlers(axios, protocol);
    await sph.checkStandardSessionKeys('g1', 'g1', [{ id: 'b', oneTimeId: 'otid-b' }, { id: 'c', oneTimeId: 'otid-c' }, { id: 'd', oneTimeId: 'otid-d' }]);
    assert.deepEqual(opened, [['otid-b', 'g1', 'kb', 4], ['otid-c', 'g1', 'kc', null]]);
    // A server on 1.3.x that returns no `identityKeyIds` at all still works.
    const older = fakeAxios({ '/api/fetch-standard-sks/': () => ({ senderKeys: { 'otid-b': 'kb' } }) });
    opened.length = 0;
    await handlers(older, protocol).fetchStandardSenderKey('g1', 'g1', 'otid-b');
    assert.deepEqual(opened, [['otid-b', 'g1', 'kb', null]]);
    // A present map that is malformed, lacks the key asked for, or names a non-integer is a typed error, not a
    // silent fall back to the active key, which would fail to open a one-time key for good.
    for (const identityKeyIds of ['four', { 'otid-b': 'four' }, { 'otid-b': 4.5 }, { 'otid-b': -1 }, {}]) {
        const bad = fakeAxios({ '/api/fetch-standard-sks/': () => ({ senderKeys: { 'otid-b': 'kb' }, identityKeyIds }) });
        await assert.rejects(handlers(bad, protocol).fetchStandardSenderKey('g1', 'g1', 'otid-b'), StickProtocolHandlersError, JSON.stringify(identityKeyIds));
    }
    // A key the server already handed out comes back as an empty string: nothing to install, nothing malformed.
    const consumed = fakeAxios({ '/api/fetch-standard-sks/': () => ({ senderKeys: { 'otid-b': '' }, identityKeyIds: { 'otid-b': 4 } }) });
    opened.length = 0;
    await handlers(consumed, protocol).fetchStandardSenderKey('g1', 'g1', 'otid-b');
    assert.deepEqual(opened, []);
});

test('a chain the server holds but the device could not re-establish is replaced by the next chain for every member', async () => {
    const partyId = STICK_ID.slice(0, 36);
    const protocol = fakeProtocol({ sessionExists: async (_m: string, stickId: string) => stickId !== STICK_ID });
    const axios = fakeAxios({
        '/api/fetch-uploaded-sks/': () => ({ stickId: STICK_ID, partyId, members: { [USER]: { exists: true }, [OTHER]: { exists: true } }, step: 40 }),
        '/api/fetch-pkbs/': () => ({ bundles: { [OTHER]: bundle(1), [USER]: bundle(2) }, usersId: [OTHER, USER] }),
        '/api/upload-sks/': () => ({ success: true }),
    });
    const sph = handlers(axios, protocol);
    const result = await sph.getStickId([], [OTHER], false, 'multi');
    assert.equal(result.stickId, partyId + '1', 'chain 0 is lost on this device: chain 1 starts');
    const upload = axios.calls.find((c) => c.url.endsWith('/api/upload-sks/'))!;
    assert.deepEqual(new Set(upload.body.usersId), new Set([USER, OTHER]));
    assert.equal(upload.body.keys[USER].stickId, partyId + '1');
    assert.ok(!protocol.log.includes('ratchetChain'), 'a fresh chain is not synced to the old step');
    // With the local session present, the chain the server names is used as before.
    const intact = fakeProtocol({ sessionExists: async () => true, getChainStep: async () => 40 });
    const quiet = fakeAxios({ '/api/fetch-uploaded-sks/': () => ({ stickId: STICK_ID, partyId, members: { [USER]: { exists: true } }, step: 40 }) });
    assert.equal((await handlers(quiet, intact).getStickId([], [OTHER], false, 'multi')).stickId, STICK_ID);
});

test('refreshIdentityKey posts whatever the native library returns, signed prekey included', async () => {
    const rotation = { id: 3, public: 'p', cipher: 'c', salt: 's', timestamp: '1', signedPreKey: { id: 9, public: 'q', signature: 'g', cipher: 'c2', salt: 's2', timestamp: '1' } };
    const protocol = fakeProtocol({ refreshIdentityKey: async () => rotation });
    const axios = fakeAxios({ '/api/update-active-ik/': () => ({}) });
    await handlers(axios, protocol).refreshIdentityKey();
    assert.deepEqual(axios.calls[0].body, rotation);
    assert.deepEqual(protocol.log, ['commitIdentityKeyRotation'], 'activated locally only after the server accepted');
    // A refused upload leaves the device on its current keys: nothing is committed.
    const refusing = fakeAxios({ '/api/update-active-ik/': () => new Error('409') });
    const untouched = fakeProtocol({ refreshIdentityKey: async () => rotation });
    await assert.rejects(handlers(refusing, untouched).refreshIdentityKey());
    assert.deepEqual(untouched.log, []);
});

const chainBundle = (publicKey: string): any => ({ ...bundle(), identityKeyId: 7, identityKey: publicKey, identityKeyChain: [
    { id: 3, public: 'root', prevKeyId: null, signature: null, timestamp: '1' },
    { id: 7, public: publicKey, prevKeyId: 3, signature: 'sig', timestamp: '2' },
] });
const notFound = () => { const error: any = new Error('404'); error.response = { status: 404 }; return error; };

test('a bundle\'s identity key chain is judged before the session is built, and a standard session pins the one-time address too', async () => {
    const protocol = fakeProtocol();
    const axios = fakeAxios({ '/api/fetch-pkb/': () => chainBundle('K7'), '/api/upload-sk/': () => ({}) });
    await handlers(axios, protocol).checkPairwiseSession(OTHER, 'otid-b');
    assert.deepEqual(protocol.log, [`trustIdentity:${OTHER}:root,K7`, 'trustIdentity:otid-b:root,K7', 'initPairwiseSession']);
    // A bundle without a chain (server before 1.4.0) is judged by its identity key alone.
    const older = fakeProtocol();
    await handlers(fakeAxios({ '/api/fetch-pkb/': () => ({ ...bundle(), identityKeyId: 2, identityKey: 'K2' }), '/api/upload-sk/': () => ({}) }), older).uploadPendingKey(OTHER, STICK_ID, 'user');
    assert.deepEqual(older.log, [`trustIdentity:${OTHER}:K2`, 'initPairwiseSession']);
    // Bulk bundles too, each member under its own id.
    const bulk = fakeProtocol();
    const members = { [OTHER]: chainBundle('K7'), 'c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b': chainBundle('K8') };
    await handlers(fakeAxios({ '/api/fetch-pkbs/': () => ({ bundles: members, usersId: Object.keys(members) }), '/api/upload-sks/': () => ({}) }), bulk).uploadSenderKeys(STICK_ID, Object.keys(members));
    assert.deepEqual(bulk.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}:root,K7`, 'trustIdentity:c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b:root,K8']);
});

test('the keys before a chain travel with it to the library, from bundles and from chain fetches', async () => {
    const prior = [{ id: 1, public: 'K1', timestamp: '1' }, { id: 2, public: 'K2', timestamp: '1' }];
    // A bundle that names keys before its chain: judged with them, for the user and the one-time address alike.
    const protocol = fakeProtocol();
    await handlers(fakeAxios({ '/api/fetch-pkb/': () => ({ ...chainBundle('K7'), priorIdentityKeys: prior }), '/api/upload-sk/': () => ({}) }), protocol).checkPairwiseSession(OTHER, 'otid-b');
    assert.deepEqual(protocol.log, [`trustIdentity:${OTHER}:root,K7|prior:K1,K2`, 'trustIdentity:otid-b:root,K7|prior:K1,K2', 'initPairwiseSession']);
    // A pending key is judged with the keys the chain fetch serves beside the chain; a server without them serves none.
    const pending = fakeProtocol({ pendingIdentityChanges: async () => [{ userId: OTHER, key: 'K1' }] });
    const sph = handlers(fakeAxios({ '/api/fetch-ik-chain/': () => ({ chain: chainBundle('K7').identityKeyChain, priorIdentityKeys: prior }) }), pending);
    await sph.resolvePendingIdentityChanges();
    assert.deepEqual(pending.log, [`trustIdentity:${OTHER}:root,K7|prior:K1,K2`]);
    assert.deepEqual(await sph.fetchIdentityKeys(OTHER), { chain: chainBundle('K7').identityKeyChain, priorIdentityKeys: prior });
    const older = handlers(fakeAxios({ '/api/fetch-ik-chain/': () => ({ chain: chainBundle('K7').identityKeyChain }) }), fakeProtocol());
    assert.deepEqual(await older.fetchIdentityKeys(OTHER), { chain: chainBundle('K7').identityKeyChain, priorIdentityKeys: [] });
    assert.deepEqual(await older.fetchIdentityKeyChain(OTHER), chainBundle('K7').identityKeyChain);
    assert.deepEqual(await handlers(fakeAxios({ '/api/fetch-ik-chain/': () => notFound() }), fakeProtocol()).fetchIdentityKeys(OTHER), { chain: [], priorIdentityKeys: [] });
    // The one-time record reconciliation before a standard send judges with them too.
    const standard = fakeProtocol({
        pairwiseSessionExists: async () => true,
        sessionExists: async () => true,
        trustedIdentity: async (id: string) => (id === 'otid-b' ? { root: 'K1', lastSeen: 'K1', verified: false } : { root: 'root', lastSeen: 'K7', verified: false }),
        getRemoteIdentityKey: async () => 'K7',
    });
    const axios = fakeAxios({
        '/api/fetch-ik-chain/': () => ({ chain: chainBundle('K7').identityKeyChain, priorIdentityKeys: prior }),
        '/api/fetch-uploaded-sks/': () => ({ members: {} }),
        '/api/upload-standard-sks/': () => ({}),
    });
    await handlers(axios, standard).checkStandardSessionKeys('group', STICK_ID, [{ id: OTHER, oneTimeId: 'otid-b' }]);
    assert.deepEqual(standard.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}:root,K7|prior:K1,K2`, 'trustIdentity:otid-b:root,K7|prior:K1,K2']);
    // A list that is not a list of keys is a typed error, on a bundle and on a chain fetch.
    await assert.rejects(handlers(fakeAxios({ '/api/fetch-pkb/': () => ({ ...chainBundle('K7'), priorIdentityKeys: 'K1' }) }), fakeProtocol()).checkPairwiseSession(OTHER, 'otid-b'), StickProtocolHandlersError);
    await assert.rejects(handlers(fakeAxios({ '/api/fetch-ik-chain/': () => ({ chain: [], priorIdentityKeys: [{ id: 1 }] }) }), fakeProtocol()).fetchIdentityKeys(OTHER), StickProtocolHandlersError);
});

test('an identity change is reported in mode warn, refused in mode enforce and silent in mode off', async () => {
    for (const [mode, expectReport, expectThrow] of [['warn', true, false], ['enforce', true, true], ['off', false, false]] as const) {
        const reported: string[] = [];
        const protocol = fakeProtocol({ trustIdentity: async () => 'changed' });
        const sph = handlers(fakeAxios({ '/api/fetch-pkb/': () => chainBundle('K7'), '/api/upload-sk/': () => ({}) }), protocol,
            { identityMode: mode, onIdentityChanged: (userId: string, status: string) => reported.push(`${userId}:${status}`) });
        let threw: any = null;
        try { await sph.uploadPendingKey(OTHER, STICK_ID, 'user'); } catch (e) { threw = e; }
        assert.equal(threw instanceof IdentityChangedError, expectThrow, mode);
        if (threw) assert.equal(threw.userId, OTHER);
        assert.deepEqual(reported, expectReport ? [`${OTHER}:changed`] : [], mode);
        assert.equal(protocol.log.includes('initPairwiseSession'), !expectThrow, `${mode}: the session is built unless refused`);
    }
    // An unverifiable chain is reported as such; the default mode is warn; the mode can be set after the server answered.
    const reported: string[] = [];
    const protocol = fakeProtocol({ trustIdentity: async () => 'invalid' });
    const sph = handlers(fakeAxios({ '/api/fetch-pkb/': () => chainBundle('K7'), '/api/upload-sk/': () => ({}) }), protocol, { onIdentityChanged: (u: string, s: string) => reported.push(`${u}:${s}`) });
    await sph.uploadPendingKey(OTHER, STICK_ID, 'user');
    assert.deepEqual(reported, [`${OTHER}:invalid`]);
    sph.setIdentityMode('enforce');
    await assert.rejects(sph.uploadPendingKey(OTHER, STICK_ID, 'user'), IdentityChangedError);
    // A chain that does not end at the bundle's identity key vouches for nothing: invalid, without asking the library.
    const mismatched: string[] = [];
    const lib = fakeProtocol();
    const mismatch = fakeAxios({ '/api/fetch-pkb/': () => ({ ...chainBundle('K7'), identityKey: 'K9' }), '/api/upload-sk/': () => ({}) });
    await handlers(mismatch, lib, { onIdentityChanged: (u: string, s: string) => mismatched.push(`${u}:${s}`) }).uploadPendingKey(OTHER, STICK_ID, 'user');
    assert.deepEqual(mismatched, [`${OTHER}:invalid`]);
    assert.deepEqual(lib.log, ['initPairwiseSession']);
    await assert.rejects(handlers(mismatch, fakeProtocol(), { identityMode: 'enforce' }).uploadPendingKey(OTHER, STICK_ID, 'user'), IdentityChangedError);
    // Own bundles are never judged.
    const own = fakeProtocol({ trustIdentity: async () => 'changed' });
    await handlers(fakeAxios({ '/api/fetch-pkb/': () => chainBundle('K7'), '/api/upload-sk/': () => ({}) }), own, { identityMode: 'enforce' }).uploadPendingKey(USER, STICK_ID, 'user');
    assert.deepEqual(own.log, ['initPairwiseSession']);
});

test('keys that arrived in messages are judged against the fetched chain after a sender key is installed', async () => {
    const reported: string[] = [];
    const statuses: Record<string, string> = { [OTHER]: 'trusted', 'otid-c': 'changed' };
    const protocol = fakeProtocol({
        pendingIdentityChanges: async () => [{ userId: OTHER, key: 'KA' }, { userId: 'otid-c', key: 'KC' }, { userId: 'otid-gone', key: 'KU' }],
        trustIdentity: async (userId: string, chain: any[]) => { protocol.log.push(`trustIdentity:${userId}:${chain.map((c) => c.public).join(',')}`); return statuses[userId]; },
    });
    const axios = fakeAxios({
        '/api/fetch-sk/': () => ({ partyExists: true, senderKey: { key: 'sealed', identityKeyId: 1 } }),
        '/api/fetch-ik-chain/': (call) => ['gone', 'otid-c', 'otid-gone'].includes(call.config.params.id) ? notFound()
            : { chain: [{ id: 1, public: `root-${call.config.params.id}`, prevKeyId: null, signature: null, timestamp: '1' }] },
    });
    const sph = handlers(axios, protocol, { onIdentityChanged: (u: string, s: string) => reported.push(`${u}:${s}`) });
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    const chainFetches = () => axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).map((c) => c.config.params.id);
    // Without a map a one-time address is asked for as a user and answers 404: it waits for a caller that knows it.
    assert.deepEqual(chainFetches(), [OTHER, 'otid-c', 'otid-gone']);
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}:root-${OTHER}`]);
    assert.deepEqual(reported, []);
    protocol.log.length = 0; axios.calls.length = 0;
    await sph.resolvePendingIdentityChanges({ 'otid-c': 'c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b', 'otid-gone': 'gone' });
    assert.deepEqual(chainFetches().sort(), [OTHER, 'c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b', 'gone']);
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}:root-${OTHER}`, 'trustIdentity:otid-c:root-c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b']);
    assert.deepEqual(reported, ['c4f6e0e2-5d6b-4f3b-9d0a-0f1e2d3c4b5b:changed'], 'reported under the user id, for the one-time address record');
    // Accepting fetches the chain and hands it to the library; an unknown user is not accepted.
    protocol.log.length = 0;
    assert.equal(await sph.acceptIdentity(OTHER), true);
    assert.deepEqual(protocol.log, [`acceptIdentity:${OTHER}`]);
    assert.equal(await sph.acceptIdentity('gone'), false);
    // A chain response without a list is a typed error.
    await assert.rejects(handlers(fakeAxios({ '/api/fetch-ik-chain/': () => ({ chain: 'nope' }) }), protocol).fetchIdentityKeyChain(OTHER), StickProtocolHandlersError);
});

test('a pending key judged a change is fetched and reported once, until the user accepts the identity', async () => {
    const reported: string[] = [];
    let pendingKey = 'KA';
    const protocol = fakeProtocol({
        sessionExists: async () => true,
        pendingIdentityChanges: async () => [{ userId: OTHER, key: pendingKey }],
        trustIdentity: async () => 'changed',
    });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': chainFor });
    const sph = handlers(axios, protocol, { onIdentityChanged: (u: string, st: string) => reported.push(`${u}:${st}`) });
    const chainFetches = () => axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).length;
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(await sph.resolvePendingIdentityChanges(), { [OTHER]: 'changed' }, 'the verdict is still returned');
    assert.equal(chainFetches(), 1, 'one chain fetch for the same pending key');
    assert.deepEqual(reported, [`${OTHER}:changed`], 'one report');
    // Another key from the same contact is judged afresh, but the user is not told twice.
    pendingKey = 'KB';
    await sph.resolvePendingIdentityChanges();
    assert.equal(chainFetches(), 2);
    assert.deepEqual(reported, [`${OTHER}:changed`]);
    // Accepting the identity clears both: a later change is judged and reported again.
    assert.equal(await sph.acceptIdentity(OTHER), true);
    await sph.resolvePendingIdentityChanges();
    assert.equal(chainFetches(), 4, 'the accept fetched the chain, then the pending key was judged again');
    assert.deepEqual(reported, [`${OTHER}:changed`, `${OTHER}:changed`]);
    // In mode off nothing is reported, and the verdict is still cached.
    const quiet: string[] = [];
    const off = handlers(fakeAxios({ '/api/fetch-ik-chain/': chainFor }), protocol, { identityMode: 'off', onIdentityChanged: (u: string) => quiet.push(u) });
    await off.resolvePendingIdentityChanges();
    await off.resolvePendingIdentityChanges();
    assert.deepEqual(quiet, []);
});

test('a change is reported once per user on the bundle path too, and once per process until accepted', async () => {
    const reported: string[] = [];
    const protocol = fakeProtocol({ trustIdentity: async () => 'changed' });
    const sph = handlers(fakeAxios({ '/api/fetch-pkb/': () => chainBundle('K7'), '/api/upload-sk/': () => ({}), '/api/fetch-ik-chain/': chainFor }), protocol,
        { onIdentityChanged: (u: string, st: string) => reported.push(`${u}:${st}`) });
    await sph.uploadPendingKey(OTHER, STICK_ID, 'user');
    await sph.uploadPendingKey(OTHER, STICK_ID, 'user');
    assert.deepEqual(reported, [`${OTHER}:changed`], 'the second bundle for the same user is judged but not reported again');
    assert.equal(protocol.log.filter((l: string) => l === 'initPairwiseSession').length, 2, 'the sessions are still built');
    assert.equal(await sph.acceptIdentity(OTHER), true);
    await sph.uploadPendingKey(OTHER, STICK_ID, 'user');
    assert.deepEqual(reported, [`${OTHER}:changed`, `${OTHER}:changed`], 'reported again after the user accepted');
});

test('in mode enforce a cached verdict still refuses the standard-key send, without another chain fetch', async () => {
    const reported: string[] = [];
    const protocol = fakeProtocol({
        pairwiseSessionExists: async () => true,
        sessionExists: async () => true,
        pendingIdentityChanges: async () => [{ userId: 'otid-b', key: 'M' }],
        trustIdentity: async () => 'changed',
    });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': chainFor, '/api/fetch-uploaded-sks/': () => ({ members: {} }), '/api/upload-standard-sks/': () => ({}) });
    const sph = handlers(axios, protocol, { identityMode: 'enforce', onIdentityChanged: (u: string, st: string) => reported.push(`${u}:${st}`) });
    const chainFetches = () => axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).length;
    const send = () => sph.checkStandardSessionKeys('g1', STICK_ID, [{ id: OTHER, oneTimeId: 'otid-b' }]);
    await assert.rejects(send, (e: any) => e instanceof IdentityChangedError && e.userId === OTHER);
    await assert.rejects(send, (e: any) => e instanceof IdentityChangedError && e.userId === OTHER);
    assert.equal(chainFetches(), 1, 'the verdict is reused');
    assert.deepEqual(reported, [`${OTHER}:changed`]);
    assert.equal(axios.calls.some((c) => c.url.endsWith('/api/upload-standard-sks/')), false);
});

test('a change of identity mode forgets the judged keys, so a change judged while off is reported under warn', async () => {
    const reported: string[] = [];
    const protocol = fakeProtocol({
        sessionExists: async () => true,
        pendingIdentityChanges: async () => [{ userId: OTHER, key: 'KA' }],
        trustIdentity: async () => 'changed',
    });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': chainFor });
    const sph = handlers(axios, protocol, { identityMode: 'off', onIdentityChanged: (u: string, st: string) => reported.push(`${u}:${st}`) });
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(reported, []);
    sph.setIdentityMode('warn');
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(reported, [`${OTHER}:changed`]);
    assert.equal(axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).length, 2, 'judged again under the new mode');
    sph.setIdentityMode('warn');
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(reported, [`${OTHER}:changed`], 'the same mode set again changes nothing');
});

test('a cached verdict is judged again after its age limit, and a chain that now vouches for the key clears it', async () => {
    const reported: string[] = [];
    let verdict: any = 'changed';
    let pending: any[] = [{ userId: OTHER, key: 'KA' }];
    const protocol = fakeProtocol({
        sessionExists: async () => true,
        pendingIdentityChanges: async () => pending,
        trustIdentity: async () => verdict,
    });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': chainFor });
    const sph = handlers(axios, protocol, { onIdentityChanged: (u: string, st: string) => reported.push(`${u}:${st}`) });
    let clock = 1_000_000;
    (sph as any).now = () => clock;
    const chainFetches = () => axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).length;
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    clock += PENDING_VERDICT_TTL_MS - 1;
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.equal(chainFetches(), 1, 'within the age limit the verdict stands');
    // The server's chain now vouches for the key (the library returns trusted and clears the pending record).
    clock += 2;
    verdict = 'trusted';
    assert.deepEqual(await sph.resolvePendingIdentityChanges(), { [OTHER]: 'trusted' });
    assert.equal(chainFetches(), 2, 'judged again once the verdict is old');
    pending = [];
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.equal(chainFetches(), 2);
    assert.deepEqual(reported, [`${OTHER}:changed`], 'the earlier change was reported once; a trusted verdict reports nothing');
});

test('the safety number hands this account\'s own chain to the library, which checks it against the device\'s keys', async () => {
    const protocol = fakeProtocol({ safetyNumber: async (own: any[], userId: string) => `${own.map((e) => e.public).join('>')}/${userId}` });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': (call) => ({ chain: [
        { id: 1, public: `root-${call.config.params.id}`, prevKeyId: null, signature: null, timestamp: '1' },
        { id: 2, public: 'later', prevKeyId: 1, signature: 's', timestamp: '2' },
    ] }) });
    assert.equal(await handlers(axios, protocol).safetyNumber(OTHER), `root-${USER}>later/${OTHER}`);
    assert.equal(await handlers(axios, fakeProtocol()).safetyNumber(OTHER), null, 'a library without safetyNumber');
});

const chainFor = (call: Call) => ({ chain: [{ id: 1, public: `root-${call.config.params.id}`, prevKeyId: null, signature: null, timestamp: '1' }] });

test('a standard key is not sent to a member whose key arrived in a message and the chain does not vouch for, in mode enforce', async () => {
    for (const mode of ['enforce', 'warn'] as const) {
        const reported: string[] = [];
        const protocol = fakeProtocol({
            pairwiseSessionExists: async () => true,
            sessionExists: async () => true,
            pendingIdentityChanges: async () => [{ userId: 'otid-b', key: 'M' }],
            trustIdentity: async (address: string) => { protocol.log.push(`trustIdentity:${address}`); return 'changed'; },
        });
        const axios = fakeAxios({
            '/api/fetch-ik-chain/': chainFor,
            '/api/fetch-uploaded-sks/': () => ({ members: {} }),
            '/api/upload-standard-sks/': () => ({}),
        });
        const sph = handlers(axios, protocol, { identityMode: mode, onIdentityChanged: (u: string, s: string) => reported.push(`${u}:${s}`) });
        const run = sph.checkStandardSessionKeys('g1', STICK_ID, [{ id: OTHER, oneTimeId: 'otid-b' }]);
        if (mode === 'enforce') await assert.rejects(run, (e: any) => e instanceof IdentityChangedError && e.userId === OTHER);
        else await run;
        const chainFetch = axios.calls.find((c) => c.url.endsWith('/api/fetch-ik-chain/'))!;
        assert.deepEqual(chainFetch.config.params, { id: OTHER, stickId: STICK_ID }, 'the chain is asked for with the session id');
        assert.deepEqual(reported, [`${OTHER}:changed`]);
        assert.equal(axios.calls.some((c) => c.url.endsWith('/api/upload-standard-sks/')), mode === 'warn', `${mode}: uploaded only when not enforced`);
    }
});

test('a one-time session the other side opened is checked against the user\'s chain before a standard key is sent through it', async () => {
    // The one-time address was pinned by trust on first use from the member's prekey message, to a key that is
    // neither the user's key in use nor their root: the chain is fetched and the address judged with it.
    const records: Record<string, any> = { 'otid-b': { root: 'M', lastSeen: 'M', verified: false }, [OTHER]: { root: 'K', lastSeen: 'K', verified: false } };
    const protocol = fakeProtocol({
        pairwiseSessionExists: async () => true,
        sessionExists: async () => true,
        trustedIdentity: async (address: string) => records[address] ?? null,
        trustIdentity: async (address: string) => { protocol.log.push(`trustIdentity:${address}`); return address === 'otid-b' ? 'changed' : 'trusted'; },
    });
    const axios = fakeAxios({ '/api/fetch-ik-chain/': chainFor, '/api/fetch-uploaded-sks/': () => ({ members: {} }), '/api/upload-standard-sks/': () => ({}) });
    const reported: string[] = [];
    const sph = handlers(axios, protocol, { identityMode: 'enforce', onIdentityChanged: (u: string, s: string) => reported.push(`${u}:${s}`) });
    await assert.rejects(sph.checkStandardSessionKeys('g1', STICK_ID, [{ id: OTHER, oneTimeId: 'otid-b' }]), IdentityChangedError);
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}`, 'trustIdentity:otid-b']);
    assert.deepEqual(reported, [`${OTHER}:changed`]);
    assert.equal(axios.calls.some((c) => c.url.endsWith('/api/upload-standard-sks/')), false);
    // The same key in use on both records, or the user's root, needs no chain; an address without a record is left to the bundle path.
    for (const oneTime of [{ root: 'K', lastSeen: 'K', verified: false }, { root: 'R', lastSeen: 'K', verified: false }, null]) {
        records['otid-b'] = oneTime; records[OTHER] = { root: 'K', lastSeen: 'K2', verified: false };
        if (oneTime && oneTime.lastSeen === 'K') records[OTHER] = { root: 'K', lastSeen: 'K', verified: false };
        axios.calls.length = 0; protocol.log.length = 0;
        await sph.checkStandardSessionKeys('g1', STICK_ID, [{ id: OTHER, oneTimeId: 'otid-b' }]);
        assert.equal(axios.calls.some((c) => c.url.endsWith('/api/fetch-ik-chain/')), false, JSON.stringify(oneTime));
        assert.equal(axios.calls.some((c) => c.url.endsWith('/api/upload-standard-sks/')), true);
    }
});

test('pending keys are judged on the receive paths without failing them, and an unmapped one-time address is asked for once', async () => {
    let fail = true;
    const pending: Array<{ userId: string; key: string }> = [{ userId: OTHER, key: 'KA' }, { userId: 'otid-x', key: 'KX' }];
    const protocol = fakeProtocol({
        sessionExists: async () => true,
        pendingIdentityChanges: async () => pending,
        trustIdentity: async (address: string) => { protocol.log.push(`trustIdentity:${address}`); return 'trusted'; },
    });
    const axios = fakeAxios({
        '/api/fetch-ik-chain/': (call) => {
            if (fail) return new Error('network');
            return call.config.params.id === 'otid-x' ? notFound() : chainFor(call);
        },
    });
    const sph = handlers(axios, protocol);
    const chainFetches = () => axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).map((c) => c.config.params.id);
    // A failing chain fetch does not fail the message check; the entry stays pending.
    assert.deepEqual(await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {}), { canDecrypt: true, partyExists: true });
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), []);
    fail = false;
    // The next check resolves the user-addressed entry with the session id; the one-time address answers 404 once.
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(chainFetches(), [OTHER, OTHER, 'otid-x']);
    assert.deepEqual(axios.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).map((c) => c.config.params.stickId), [STICK_ID, STICK_ID, STICK_ID]);
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), [`trustIdentity:${OTHER}`]);
    pending.splice(0, 1);
    await sph.canDecrypt('post', STICK_ID, OTHER, {}, () => {}, () => {});
    assert.deepEqual(chainFetches(), [OTHER, OTHER, 'otid-x'], 'not asked again while unmapped');
    // A caller that knows the user behind the one-time id resolves it.
    const single = fakeAxios({
        '/api/fetch-standard-sks/': () => ({ senderKeys: { 'otid-x': 'kx' }, identityKeyIds: { 'otid-x': 2 } }),
        '/api/fetch-ik-chain/': chainFor,
    });
    protocol.log.length = 0;
    await handlers(single, protocol).fetchStandardSenderKey(STICK_ID, 'g1', 'otid-x', OTHER);
    assert.deepEqual(single.calls.filter((c) => c.url.endsWith('/api/fetch-ik-chain/')).map((c) => c.config.params), [{ id: OTHER, stickId: STICK_ID }]);
    assert.deepEqual(protocol.log.filter((l: string) => l.startsWith('trustIdentity')), ['trustIdentity:otid-x']);
    assert.equal(sph['unmappedPendingAddresses'].has('otid-x'), true, 'the other instance\'s memo is its own');
});

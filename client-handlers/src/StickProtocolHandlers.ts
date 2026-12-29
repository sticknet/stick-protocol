/*
 *  Copyright © 2018-2026 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */


/**
 *  This class contains common handler methods needed for the StickProtocol client-side. These handlers may differ
 *  from one application to another. So, you are free to write your own handlers. These handlers can be implemented
 *  using Java/Kotlin/Swift/Objective-C or any other programming language. This file is an example implementation of
 *  the StickProtocolHandlers in TypeScript.
 *
 *  Wire contract: see README.md next to this file. Request bodies are written here in camelCase and the `axios`
 *  instance the integrator supplies converts them to snake_case; query strings are not converted, and the server
 *  reads both spellings. Responses arrive camelCased by the same instance.
 *
 *  @author Omar Basem
 */

export type StickProtocol = {
    initPairwiseSession: (bundle: any) => Promise<boolean | void>;
    getSenderKey: (userId: string, memberId: string, stickId: string, encrypt: boolean) => Promise<any>;
    createStickySession: (userId: string, stickId: string) => Promise<any>;
    sessionExists: (memberId: string, stickId: string) => Promise<boolean>;
    reinitMyStickySession: (userId: string, senderKey: any) => Promise<boolean | void>;
    initStickySession: (memberId: string, stickId: string, key: string, identityKeyId: number) => Promise<void>;
    pairwiseSessionExists: (oneTimeId: string) => Promise<boolean>;
    generatePreKeys: (nextPreKeyId: number, count: number) => Promise<any>;
    getChainStep: (userId: string, stickId: string) => Promise<number>;
    ratchetChain: (userId: string, stickId: string, steps: number) => Promise<void>;
    refreshSignedPreKey: () => Promise<any>;
    refreshIdentityKey: () => Promise<any>;
    /** Activates the identity key and signed prekey the last `refreshIdentityKey` prepared, after the server accepted them. */
    commitIdentityKeyRotation: () => Promise<boolean | void>;
    /**
     * Judges a contact's identity key chain against what the device trusts. `priorIdentityKeys` are the contact's
     * keys the chain does not reach, as the server serves them beside it (server library 1.4.1; Android 1.3.3 and
     * iOS 1.3.5 read them, older libraries ignore the argument): accepted for incoming material only.
     */
    trustIdentity: (userId: string, chain: IdentityChainEntry[], priorIdentityKeys?: PriorIdentityKey[]) => Promise<IdentityStatus>;
    /** The user accepted a changed identity: the chain's start becomes the contact's new root. */
    acceptIdentity: (userId: string, chain: IdentityChainEntry[]) => Promise<boolean>;
    /** Contacts whose messages arrived under a key other than the one in use, not yet judged against the chain. */
    pendingIdentityChanges: () => Promise<Array<{ userId: string; key: string }>>;
    /** What the device trusts about an address (a user id or a one-time id): keys base64, or null when it has no record. */
    trustedIdentity: (userId: string) => Promise<{ root: string; lastSeen: string; pending?: string; verified: boolean } | null>;
    /** The 60-digit safety number with `userId`, from the root of this account's own chain (verified against the device's keys) and the contact's pinned root; null when either is missing. */
    safetyNumber?: (ownChain: IdentityChainEntry[], userId: string) => Promise<string | null>;
    initStandardGroupSession: (oneTimeId: string, stickId: string, senderKey: string, identityKeyId?: number | null) => Promise<void>;
    /** The identity public key (base64) of the other side of the pairwise session with `oneTimeId`, or null when there is none. */
    getRemoteIdentityKey?: (oneTimeId: string) => Promise<string | null>;
};

export type StickProtocolHandlersData = {
    axios: any;
    userId: string;
    userOneTimeId: string;
    URL: string;
    token: string;
    /** What to do when a contact's identity changes without a valid chain; the server serves it (`identityMode`). Default 'warn'. */
    identityMode?: IdentityMode;
    /** Called when a contact's identity changed ('changed') or presented an unverifiable chain ('invalid'), in modes warn and enforce. */
    onIdentityChanged?: (userId: string, status: 'changed' | 'invalid') => void;
};

/** `off`: accept silently (as before 1.4.0); `warn`: report and continue; `enforce`: report and refuse the operation. */
export type IdentityMode = 'off' | 'warn' | 'enforce';

/**
 * The native library's verdict on a chain: `pinned` (first contact), `trusted` (the key on record, or a rotation
 * the chain vouches for), `changed` (the chain does not reach the trusted key) or `invalid` (a malformed chain).
 */
export type IdentityStatus = 'pinned' | 'trusted' | 'changed' | 'invalid';

/** One link of an identity key chain as the server serves it (`identity_key_chain`, `fetch-ik-chain`), camel-cased. */
export type IdentityChainEntry = { id: number; public: string; prevKeyId: number | null; signature: string | null; timestamp: string | number };
/** A key of the contact the chain does not reach (`priorIdentityKeys`, server library 1.4.1). */
export type PriorIdentityKey = { id: number; public: string; timestamp: string | number };
/** A contact's chain and the keys before it, as `fetch-ik-chain` serves them. */
export type IdentityKeys = { chain: IdentityChainEntry[]; priorIdentityKeys: PriorIdentityKey[] };

/** How a member is identified in `uploadPendingKey`: by their user id or by a one-time id of one of their devices. */
export type MemberIdKind = 'user' | 'oneTime';

/** The sender key as `fetch-sk` returns it: `id` and `step` only for the caller's own key. */
export type TFetchedSenderKey = {
    key: string;
    identityKeyId: number;
    id?: number;
    step?: number;
};

/** A party member as `getStickId` accepts it: an object with an id, or the id itself. */
export type MemberRef = { id: string } | string;

/** The party types the server's `get_stick_id` distinguishes. `self` is kept for callers that used it. */
export type PartyType = 'group' | 'multi' | 'individual' | 'self';

/**
 * Thrown when the server's response does not have the shape the handlers rely on. The message names the endpoint
 * and the field, never the content, so it is safe to report.
 */
export class StickProtocolHandlersError extends Error {
    readonly endpoint: string;
    readonly field: string;

    constructor(endpoint: string, field: string, expected: string) {
        super(`${endpoint}: expected ${field} to be ${expected}`);
        this.name = 'StickProtocolHandlersError';
        this.endpoint = endpoint;
        this.field = field;
    }
}

/** Thrown in mode `enforce` when a contact's identity changed, or its chain could not be verified, and the operation was refused. */
export class IdentityChangedError extends Error {
    readonly userId: string;
    readonly status: 'changed' | 'invalid';

    constructor(userId: string, status: 'changed' | 'invalid') {
        super(`identity of ${userId} ${status === 'changed' ? 'changed without a valid chain to the trusted key' : 'presented an unverifiable key chain'}`);
        this.name = 'IdentityChangedError';
        this.userId = userId;
        this.status = status;
    }
}

/** The chain a bundle carries, or a one-link chain from its identity key when the server did not send one (before 1.4.0). */
function chainOf(bundle: Record<string, any>): IdentityChainEntry[] {
    if (Array.isArray(bundle.identityKeyChain)) return bundle.identityKeyChain;
    return [{ id: bundle.identityKeyId, public: bundle.identityKey, prevKeyId: null, signature: null, timestamp: '' }];
}

/**
 * The keys before the chain a server answer carries (`priorIdentityKeys` on a bundle or a chain fetch, server
 * library 1.4.1), or none for a server that does not send them. Present, it must be a list of entries with a
 * string `public`: anything else is a typed error, since a half-read list would vouch for the wrong keys.
 */
function priorKeysOf(endpoint: string, data: Record<string, any>): PriorIdentityKey[] {
    const prior = data.priorIdentityKeys;
    if (prior === undefined || prior === null) return [];
    if (!Array.isArray(prior) || !prior.every((entry) => isObject(entry) && typeof entry.public === 'string')) {
        throw new StickProtocolHandlersError(endpoint, 'priorIdentityKeys', 'a list of keys');
    }
    return prior;
}

/**
 * The recipient's identity key id a standard-key fetch names for `oneTimeId` (`identityKeyIds`, server library 1.4.0),
 * or null when the server did not say: the key was uploaded without one and opens with the active identity key.
 */
function identityKeyIdOf(data: any, oneTimeId: string): number | null {
    const ids = data.identityKeyIds;
    if (ids === undefined) return null; // a server before library 1.4.0: the key opens with the active identity key
    // Present, so the server is current: the map must be an object naming every key asked for, with null or a key id.
    const map = expectObject('fetch-standard-sks', ids, 'identityKeyIds');
    if (!(oneTimeId in map)) throw new StickProtocolHandlersError('fetch-standard-sks', `identityKeyIds.${oneTimeId}`, 'an entry for every key fetched');
    const id = map[oneTimeId];
    if (id === null) return null;
    if (typeof id !== 'number' || !Number.isSafeInteger(id) || id < 0) {
        throw new StickProtocolHandlersError('fetch-standard-sks', `identityKeyIds.${oneTimeId}`, 'null or a non-negative integer key id');
    }
    return id;
}

/**
 * A fetched standard sender key, or null when there is none to install: the server answers null for a key nobody
 * uploaded and an empty string for one it already handed out (it blanks the stored key on the first fetch), so a
 * repeated fetch after a lost response must not be read as a malformed answer.
 */
function fetchedStandardKey(senderKeys: Record<string, any>, oneTimeId: string): string | null {
    const value = senderKeys[oneTimeId];
    if (value == null || value === '') return null;
    return expectString('fetch-standard-sks', value, `senderKeys.${oneTimeId}`);
}

function isObject(value: unknown): value is Record<string, any> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expectObject(endpoint: string, value: unknown, field: string): Record<string, any> {
    if (!isObject(value)) throw new StickProtocolHandlersError(endpoint, field, 'an object');
    return value;
}

function expectString(endpoint: string, value: unknown, field: string): string {
    if (typeof value !== 'string' || value.length === 0) throw new StickProtocolHandlersError(endpoint, field, 'a non-empty string');
    return value;
}

function expectStringArray(endpoint: string, value: unknown, field: string): string[] {
    if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) {
        throw new StickProtocolHandlersError(endpoint, field, 'a list of ids');
    }
    return value;
}

function expectNumber(endpoint: string, value: unknown, field: string): number {
    if (typeof value !== 'number' || !Number.isFinite(value)) throw new StickProtocolHandlersError(endpoint, field, 'a number');
    return value;
}

function expectBoolean(endpoint: string, value: unknown, field: string): boolean {
    if (typeof value !== 'boolean') throw new StickProtocolHandlersError(endpoint, field, 'a boolean');
    return value;
}

function optionalNumber(endpoint: string, value: unknown, field: string): number {
    return value === undefined || value === null ? 0 : expectNumber(endpoint, value, field);
}

/**
 * A PreKeyBundle as the server returns it: every field the handlers read, and every field the native library reads
 * from it (`initPairwiseSession` builds a Signal PreKeyBundle from `localId`, `signedPreKeyId`, `signedPreKey`,
 * `signature`, `identityKey`, and `preKeyId`/`preKey` when the server had a one-time PreKey to hand out; a bundle
 * from an exhausted pool has neither). `userId` is the address the session is stored under.
 */
function expectBundle(endpoint: string, value: unknown, field: string): Record<string, any> {
    const bundle = expectObject(endpoint, value, field);
    expectString(endpoint, bundle.userId, `${field}.userId`);
    expectNumber(endpoint, bundle.localId, `${field}.localId`);
    expectNumber(endpoint, bundle.identityKeyId, `${field}.identityKeyId`);
    expectString(endpoint, bundle.identityKey, `${field}.identityKey`);
    expectNumber(endpoint, bundle.signedPreKeyId, `${field}.signedPreKeyId`);
    expectString(endpoint, bundle.signedPreKey, `${field}.signedPreKey`);
    expectString(endpoint, bundle.signature, `${field}.signature`);
    if (bundle.preKeyId === null) delete bundle.preKeyId;
    if (bundle.preKey === null) delete bundle.preKey;
    if (bundle.preKeyId !== undefined || bundle.preKey !== undefined) {
        expectNumber(endpoint, bundle.preKeyId, `${field}.preKeyId`);
        expectString(endpoint, bundle.preKey, `${field}.preKey`);
    }
    priorKeysOf(endpoint, bundle);  // present, the list must be one of keys: checked here, where the endpoint is known
    return bundle;
}

const memberIds = (members: MemberRef[] | null | undefined): string[] =>
    (members ?? []).map((member) => (typeof member === 'string' ? member : member.id)).filter((id) => id != null);

function isNotFound(error: any): boolean {
    return isObject(error) && isObject(error.response) && error.response.status === 404;
}

/** How long a `changed` or `invalid` verdict on a pending key stands before the key is judged again. */
export const PENDING_VERDICT_TTL_MS = 10 * 60 * 1000;

export default class StickProtocolHandlers {
    StickProtocol: StickProtocol;
    axios: any;
    userId: string;
    userOneTimeId: string;
    URL: string;
    token: string;
    httpConfig: { headers: { Authorization: string } };
    identityMode: IdentityMode;
    onIdentityChanged?: (userId: string, status: 'changed' | 'invalid') => void;
    /** Pending addresses the server did not know as users (one-time ids without a map), not asked again until mapped. */
    private unmappedPendingAddresses = new Set<string>();
    /**
     * Pending keys the library judged `changed` or `invalid`, by address. The same key is not judged again (no
     * chain fetch, no second report) until the user accepts the identity, another key arrives, the identity mode
     * changes or the verdict is older than `PENDING_VERDICT_TTL_MS`: every receive path resolves pending keys, so
     * one changed contact would otherwise cost a chain fetch and a report per message. A verdict cannot change by
     * itself: a rotation reaches the server before the key is used, so a key the chain does not vouch for stays
     * unvouched, and a chain that does vouch for the key, fetched by any path for the same address, clears the
     * pending key in the library's record. The age limit is a guard for the case that order is ever broken, and
     * for an `invalid` verdict from a chain the server served damaged.
     */
    private judgedPendingKeys = new Map<string, { key: string; status: IdentityStatus; userId: string; judgedAt: number }>();
    /** The clock the verdicts' age is measured with; tests replace it. */
    private now: () => number = () => Date.now();
    /** Users whose change was reported through `onIdentityChanged` in this process: one report per user, until accepted. */
    private reportedChanges = new Set<string>();

    constructor(StickProtocol: StickProtocol, data: StickProtocolHandlersData) {
        this.StickProtocol = StickProtocol;
        this.axios = data.axios;
        this.userId = data.userId;
        this.userOneTimeId = data.userOneTimeId;
        this.URL = data.URL;
        this.token = data.token;
        this.httpConfig = { headers: { Authorization: data.token } };
        this.identityMode = data.identityMode ?? 'warn';
        this.onIdentityChanged = data.onIdentityChanged;
    }

    /**
     * The identity mode the server serves (`get-app-settings`, the login bundle); the app sets it at start-up. A
     * change of mode forgets what was judged and reported under the old one, so a change judged while reports were
     * off is judged and reported again under a mode that reports.
     */
    setIdentityMode(mode: IdentityMode) {
        if (mode !== this.identityMode) {
            this.judgedPendingKeys.clear();
            this.reportedChanges.clear();
        }
        this.identityMode = mode;
    }

    /** Tells the integrator about a change once per user (until `acceptIdentity`), and not at all in mode `off`. */
    private reportChange(userId: string, status: 'changed' | 'invalid') {
        if (this.identityMode === 'off' || this.reportedChanges.has(userId)) return;
        this.reportedChanges.add(userId);
        this.onIdentityChanged?.(userId, status);
    }

    /**
     * Judges `chain` for `memberId` through the native library and acts on the identity mode: a change (or an
     * unverifiable chain) is reported through `onIdentityChanged` in modes warn and enforce, and in mode enforce
     * the operation is refused with `IdentityChangedError`. Pinned and trusted outcomes are silent. The record is
     * updated in every mode, so a later switch to enforce judges against what the device has seen.
     */
    private async checkIdentity(memberId: string, bundle: Record<string, any>, oneTimeId?: string) {
        if (memberId === this.userId) return;
        // The chain must end at the key the session is about to be built against: a chain that vouches for some
        // other key says nothing about this bundle, and is treated as no chain at all.
        const chain = chainOf(bundle);
        const prior = priorKeysOf('bundle', bundle);  // already checked by expectBundle; never throws here
        const end = chain[chain.length - 1];
        const endsAtBundleKey = isObject(end) && end.public === bundle.identityKey;
        // A standard session is addressed by the one-time id: that record is judged and pinned with the same
        // chain, so a message under another key is judged against the user's identity, not met as a first contact.
        for (const address of oneTimeId ? [memberId, oneTimeId] : [memberId]) {
            const status: IdentityStatus = endsAtBundleKey ? await this.StickProtocol.trustIdentity(address, chain, prior) : 'invalid';
            if (status === 'pinned' || status === 'trusted') continue;
            if (this.identityMode === 'off') return;
            this.reportChange(memberId, status);
            if (this.identityMode === 'enforce') throw new IdentityChangedError(memberId, status);
            return;
        }
    }

    /** The identity key chain the server holds for `userId`, to its active key; `[]` when the user is unknown. */
    async fetchIdentityKeyChain(userId: string, stickId?: string | null): Promise<IdentityChainEntry[]> {
        return (await this.fetchIdentityKeys(userId, stickId)).chain;
    }

    /**
     * The chain the server holds for `userId`, to its active key, and the user's keys before it (`priorIdentityKeys`,
     * empty from a server before library 1.4.1); an empty chain when the user is unknown.
     */
    async fetchIdentityKeys(userId: string, stickId?: string | null): Promise<IdentityKeys> {
        let res;
        try {
            res = await this.get('/api/fetch-ik-chain/', stickId ? { id: userId, stickId } : { id: userId });
        } catch (error) {
            if (isNotFound(error)) return { chain: [], priorIdentityKeys: [] };
            throw error;
        }
        const data = expectObject('fetch-ik-chain', res.data, 'response');
        if (!Array.isArray(data.chain)) throw new StickProtocolHandlersError('fetch-ik-chain', 'chain', 'a list');
        return { chain: data.chain, priorIdentityKeys: priorKeysOf('fetch-ik-chain', data) };
    }

    /**
     * Judges every identity key that arrived in a message and is not the one on record: fetches the contact's
     * chain (with `stickId`, so a session participant the caller is not otherwise connected to can be asked
     * about) and lets the native library decide. A rotation clears the entry; a change is reported through
     * `onIdentityChanged` and stays pending until the user accepts it or a later chain vouches for it. Keys met
     * under a one-time id (standard sessions) are mapped to their user through `userIdByOneTimeId` when the
     * caller knows it; an unmapped one-time id is asked for as a user once, and not again until mapped. Returns
     * the verdicts by address. Never throws for a change; a failed fetch leaves the entry for a later call.
     */
    async resolvePendingIdentityChanges(userIdByOneTimeId: Record<string, string> = {}, stickId?: string | null, alreadyJudged: Record<string, IdentityStatus> = {}): Promise<Record<string, IdentityStatus>> {
        const statuses: Record<string, IdentityStatus> = {};
        const pending = await this.StickProtocol.pendingIdentityChanges();
        for (const entry of pending) {
            if (alreadyJudged[entry.userId]) continue;  // judged earlier in the same operation: one report per call
            const judged = this.judgedPendingKeys.get(entry.userId);
            if (judged && judged.key === entry.key && this.now() - judged.judgedAt < PENDING_VERDICT_TTL_MS) {
                statuses[entry.userId] = judged.status;  // the same key, judged before: the verdict stands without a fetch
                continue;
            }
            const mapped = userIdByOneTimeId[entry.userId];
            if (mapped) this.unmappedPendingAddresses.delete(entry.userId);
            else if (this.unmappedPendingAddresses.has(entry.userId)) continue;
            const userId = mapped ?? entry.userId;
            const { chain, priorIdentityKeys } = await this.fetchIdentityKeys(userId, stickId);
            if (chain.length === 0) {
                if (!mapped) this.unmappedPendingAddresses.add(entry.userId);
                continue;
            }
            const status = await this.StickProtocol.trustIdentity(entry.userId, chain, priorIdentityKeys);
            statuses[entry.userId] = status;
            if (status === 'changed' || status === 'invalid') {
                this.judgedPendingKeys.set(entry.userId, { key: entry.key, status, userId, judgedAt: this.now() });
                this.reportChange(userId, status);
            } else {
                this.judgedPendingKeys.delete(entry.userId);
            }
        }
        return statuses;
    }

    /** `resolvePendingIdentityChanges` for a receive path: a failure to fetch a chain must not fail the message. */
    private async resolvePendingQuietly(userIdByOneTimeId: Record<string, string>, stickId: string, alreadyJudged: Record<string, IdentityStatus> = {}) {
        try { await this.resolvePendingIdentityChanges(userIdByOneTimeId, stickId, alreadyJudged); } catch { /* the entry stays pending for the next call */ }
    }

    /**
     * A standard session is addressed by the member's one-time id, and a session the other side opened (its
     * prekey message arrived first) pinned that address by trust on first use, apart from anything known about
     * the user. Before sending through it, the one-time record is checked against the user's record: the same key
     * in use, or the user's root, needs nothing more; anything else is judged against the user's chain, which is
     * fetched for that (and the user's own record judged with it). Returns the verdict, or null when the address
     * has no record yet (the bundle path pins it) or the server has no chain.
     */
    private async reconcileOneTimeIdentity(userId: string, oneTimeId: string, stickId: string): Promise<IdentityStatus | null> {
        const one = await this.StickProtocol.trustedIdentity(oneTimeId);
        if (!one) return null;
        const user = await this.StickProtocol.trustedIdentity(userId);
        if (user && !one.pending && (one.lastSeen === user.lastSeen || one.lastSeen === user.root)) return 'trusted';
        const { chain, priorIdentityKeys } = await this.fetchIdentityKeys(userId, stickId);
        if (chain.length === 0) return null;
        const userStatus = await this.StickProtocol.trustIdentity(userId, chain, priorIdentityKeys);
        const status = await this.StickProtocol.trustIdentity(oneTimeId, chain, priorIdentityKeys);
        const worst: IdentityStatus = status === 'changed' || status === 'invalid' ? status : userStatus;
        if (worst === 'changed' || worst === 'invalid') this.reportChange(userId, worst);
        return worst;
    }

    /** The user accepted `userId`'s new identity: the chain's start becomes the trusted root. */
    async acceptIdentity(userId: string): Promise<boolean> {
        const chain = await this.fetchIdentityKeyChain(userId);
        if (chain.length === 0) return false;
        const accepted = await this.StickProtocol.acceptIdentity(userId, chain);
        if (accepted) {
            // A later change of this user's key is judged and reported afresh.
            this.reportedChanges.delete(userId);
            for (const [address, judged] of Array.from(this.judgedPendingKeys)) {
                if (judged.userId === userId || address === userId) this.judgedPendingKeys.delete(address);
            }
        }
        return accepted;
    }

    /**
     * The 60-digit safety number with `userId`, or null when the contact is not pinned yet, the library has no
     * `safetyNumber`, or this account's own chain as the server serves it does not start at a key the device holds.
     */
    async safetyNumber(userId: string): Promise<string | null> {
        if (!this.StickProtocol.safetyNumber) return null;
        const own = await this.fetchIdentityKeyChain(this.userId);
        if (own.length === 0) return null;
        return this.StickProtocol.safetyNumber(own, userId);
    }

    private get(path: string, params: Record<string, any>) {
        return this.axios.get(`${this.URL}${path}`, { ...this.httpConfig, params });
    }

    private post(path: string, body: any) {
        return this.axios.post(`${this.URL}${path}`, body, this.httpConfig);
    }

    /**
     * The stick id to encrypt with for a party, uploading the sender keys its members lack and syncing the chain.
     *
     * `type` is `group` (one group, `groups[0]`), `multi` (any set of groups and connections, or with `isProfile`
     * the caller's connections plus the caller), or `individual` (the caller alone; `self` is the same). `groups`
     * and `connections` may be null when the type does not read them.
     */
    async getStickId(
        groups: MemberRef[] | null,
        connections: MemberRef[] | null,
        isProfile: boolean | null,
        type: PartyType,
        providedPartyId: string | null = null
    ) {
        const userId = this.userId;
        let groupsIds: string[] = [],
            connectionsIds: string[] = [];

        if (type === 'multi') {
            if (!isProfile) {
                groupsIds = memberIds(groups);
                connectionsIds = memberIds(connections);
            } else {
                connectionsIds = memberIds(connections);
                connectionsIds.push(userId);
            }
        } else if (type === 'group') {
            groupsIds = memberIds(groups).slice(0, 1);
            if (groupsIds.length === 0) throw new StickProtocolHandlersError('getStickId', 'groups', 'one group for type group');
        } else if (type === 'self') {
            connectionsIds = [userId];
        }

        const body: any = {
            groupsIds,
            connectionsIds,
            isSticky: true,
            isProfile,
            type,
        };
        if (providedPartyId) body.partyId = providedPartyId;

        const res = await this.post('/api/fetch-uploaded-sks/', body);
        const data = expectObject('fetch-uploaded-sks', res.data, 'response');
        let stickId = expectString('fetch-uploaded-sks', data.stickId, 'stickId');
        const partyId = data.partyId;
        const usersId = data.bundlesToFetch === undefined ? [] : expectStringArray('fetch-uploaded-sks', data.bundlesToFetch, 'bundlesToFetch');

        // The server holds this device's sender key for the chain, but the device has no local session for it: the
        // key could not be re-established at login (its PreKey was pruned, or it did not decrypt). The device cannot
        // encrypt on that chain, so it starts the next one for every member, as the server does when a chain
        // expires. Members keep the old chain's keys for the messages already on it.
        const members = isObject(data.members) ? data.members : {};
        const own = members[userId];
        if (isObject(own) && own.exists === true && typeof partyId === 'string' && stickId.length > partyId.length
            && !(await this.StickProtocol.sessionExists(userId, stickId))) {
            const chainId = Number(stickId.slice(partyId.length));
            if (!Number.isInteger(chainId)) throw new StickProtocolHandlersError('fetch-uploaded-sks', 'stickId', 'a party id followed by a chain number');
            stickId = partyId + String(chainId + 1);
            await this.uploadSenderKeys(stickId, Object.keys(members));
            return { partyId, stickId, groupsIds, connectionsIds };
        }

        if (usersId.length > 0) {
            await this.uploadSenderKeys(stickId, usersId);
        }

        await this.syncChain(optionalNumber('fetch-uploaded-sks', data.step, 'step'), stickId);

        return { partyId, stickId, groupsIds, connectionsIds };
    }

    /**
     * Fetches the PreKeyBundles of `usersId` (or of the members of `groupId`), builds a pairwise session with each
     * and uploads a sender key of `stickId` for each. The stick id goes with the bundle request, so the server can
     * apply the session rule: members of a Party who are neither connected nor in a common group with the caller
     * are still participants of the session.
     */
    async uploadSenderKeys(stickId: string, usersId: string[] | null = null, groupId: string | null = null) {
        const data: any = usersId ? { usersId, stickId } : { groupId, stickId };
        const bundlesRes = await this.post('/api/fetch-pkbs/', data);
        const response = expectObject('fetch-pkbs', bundlesRes.data, 'response');
        const bundles = expectObject('fetch-pkbs', response.bundles, 'bundles');
        const members = expectStringArray('fetch-pkbs', response.usersId, 'usersId');
        const keys: any = {};

        for (const memberId of members) {
            const bundle = expectBundle('fetch-pkbs', bundles[memberId], `bundles.${memberId}`);
            await this.checkIdentity(memberId, bundle);
            await this.StickProtocol.initPairwiseSession(bundle);
            const preKeyId = bundle.preKeyId;
            const identityKeyId = bundle.identityKeyId;

            if (memberId === this.userId) {
                // The native library answers null when it could not create the session; nothing is uploaded then.
                const encryptionSenderKey = expectObject('createStickySession', await this.StickProtocol.createStickySession(this.userId, stickId), 'sender key');
                expectNumber('createStickySession', encryptionSenderKey.id, 'sender key.id');
                expectString('createStickySession', encryptionSenderKey.key, 'sender key.key');
                encryptionSenderKey['preKeyId'] = preKeyId;
                encryptionSenderKey['identityKeyId'] = identityKeyId;
                encryptionSenderKey['stickId'] = stickId;
                keys[memberId] = encryptionSenderKey;
            } else {
                const key = expectString('getSenderKey', await this.StickProtocol.getSenderKey(this.userId, memberId, stickId, true), 'sender key');
                keys[memberId] = { identityKeyId, preKeyId, key, stickId, forUser: memberId };
            }
        }

        await this.post('/api/upload-sks/', { keys, usersId: members });
    }

    /**
     * Whether a sticky session of `memberId` for `stickId` is available, fetching and installing its sender key
     * when it is not yet.
     *
     * `fetchingSenderKeys` is the integrator's map of sender keys for which a request to the owner is pending, keyed
     * by `stickId + memberId`. The flag is set when the server answers that the key is pending and stays set until
     * the owner's upload arrives; the integrator's listener for that event must call `senderKeyReceived` (or clear
     * the entry) before calling this method again. Every other outcome clears the flag here, including a thrown
     * request error and a malformed answer, so a failed request never leaves a session marked pending for good.
     * Only a `senderKey` that is absent or null means pending; any other value must be the key.
     */
    async canDecrypt(
        entityId: string,
        stickId: string,
        memberId: string,
        fetchingSenderKeys: { [key: string]: boolean },
        successCallback: () => void,
        pendingCallback: () => void
    ): Promise<{ canDecrypt: boolean; partyExists: boolean }> {
        const flag = stickId + memberId;
        const sessionExists = await this.StickProtocol.sessionExists(memberId, stickId);
        if (sessionExists) {
            // Nothing to fetch; a pending key left by an earlier message (or a failed earlier resolution) is judged.
            await this.resolvePendingQuietly({}, stickId);
            successCallback();
            return { canDecrypt: true, partyExists: true };
        }

        if (!this.httpConfig.headers.Authorization) {
            pendingCallback();
            return { canDecrypt: false, partyExists: true };
        }

        if (fetchingSenderKeys[flag]) {
            // A request to the owner is already pending; wait for the received-keys event.
            pendingCallback();
            return { canDecrypt: false, partyExists: true };
        }

        fetchingSenderKeys[flag] = true;
        let partyExists: boolean;
        let senderKey: Record<string, any> | null;
        try {
            const body = { stickId, memberId, isInvitation: `${entityId}`.includes('invitation') };
            const response = await this.post('/api/fetch-sk/', body);
            const data = expectObject('fetch-sk', response.data, 'response');
            partyExists = expectBoolean('fetch-sk', data.partyExists, 'partyExists');
            senderKey = data.senderKey == null ? null : expectObject('fetch-sk', data.senderKey, 'senderKey');
        } catch (error) {
            fetchingSenderKeys[flag] = false;
            throw error;
        }

        if (!partyExists) {
            fetchingSenderKeys[flag] = false;
            return { canDecrypt: false, partyExists: false };
        }

        if (senderKey === null) {
            // The owner has been asked for the key; the flag stays set until it arrives.
            pendingCallback();
            return { canDecrypt: false, partyExists: true };
        }

        fetchingSenderKeys[flag] = false;
        const key = expectString('fetch-sk', senderKey.key, 'senderKey.key');
        const identityKeyId = expectNumber('fetch-sk', senderKey.identityKeyId, 'senderKey.identityKeyId');
        if (memberId !== this.userId) {
            await this.StickProtocol.initStickySession(memberId, stickId, key, identityKeyId);
            await this.resolvePendingQuietly({}, stickId);
        } else {
            // The caller's own key: the native library restores the chain from `id` and `step` as well, and reads
            // both without checking, so they are checked here. Only the fields it reads are passed on.
            const id = expectNumber('fetch-sk', senderKey.id, 'senderKey.id');
            const step = expectNumber('fetch-sk', senderKey.step, 'senderKey.step');
            const ownKey: TFetchedSenderKey & { stickId: string } = { id, key, identityKeyId, step, stickId };
            await this.StickProtocol.reinitMyStickySession(this.userId, ownKey);
        }
        successCallback();
        return { canDecrypt: true, partyExists: true };
    }

    /** To be called by the integrator's listener when the owner of a pending sender key has uploaded it. */
    senderKeyReceived(fetchingSenderKeys: { [key: string]: boolean }, stickId: string, memberId: string) {
        fetchingSenderKeys[stickId + memberId] = false;
    }

    async checkPairwiseSession(userId: string, oneTimeId: string) {
        const exists = await this.StickProtocol.pairwiseSessionExists(oneTimeId);

        if (!exists) {
            const { data } = await this.get('/api/fetch-pkb/', { id: userId, isSticky: false });
            const pkb = expectBundle('fetch-pkb', data, 'response');
            await this.checkIdentity(userId, pkb, oneTimeId);
            pkb.userId = oneTimeId;
            await this.StickProtocol.initPairwiseSession(pkb);
        }
    }

    async refillPreKeys(nextPreKeyId: number, count: number) {
        const preKeys = await this.StickProtocol.generatePreKeys(nextPreKeyId, count);
        if (!Array.isArray(preKeys) || preKeys.length === 0) {
            throw new StickProtocolHandlersError('generatePreKeys', 'preKeys', 'a non-empty list');
        }
        await this.post('/api/upload-pre-keys/', { preKeys, nextPreKeyId: nextPreKeyId + count });
    }

    /**
     * Answers a pending-key request: fetches the member's bundle for the session, builds a pairwise session and
     * uploads a sender key of `stickId` encrypted to them.
     *
     * `memberIdKind` says whether `memberId` is a user id or a one-time id. A sticky session's sender key is only
     * uploaded for a user id; one-time ids belong to standard sessions, whose keys `checkStandardSessionKeys`
     * serves, so for them this method does nothing (before 1.3.0 it fetched a bundle for the id, which the server
     * cannot resolve). When the kind is not given, the pre-1.3.0 heuristic (a 36-character id is a user id) is
     * used; pass it explicitly, the heuristic is kept for callers that have not moved yet.
     */
    async uploadPendingKey(memberId: string, stickId: string, memberIdKind?: MemberIdKind) {
        const isUser = memberIdKind ? memberIdKind === 'user' : memberId.length === 36;
        if (!isUser || stickId.length < 36) return;

        const { data } = await this.get('/api/fetch-pkb/', { id: memberId, isSticky: true, stickId });
        const pkb = expectBundle('fetch-pkb', data, 'response');
        await this.checkIdentity(memberId, pkb);
        await this.StickProtocol.initPairwiseSession(pkb);
        const { preKeyId, identityKeyId } = pkb;
        const key = expectString('getSenderKey', await this.StickProtocol.getSenderKey(this.userId, memberId, stickId, true), 'sender key');
        await this.post('/api/upload-sk/', { preKeyId, identityKeyId, key, stickId, forUser: memberId });
    }

    async syncChain(step: number, stickId: string) {
        if (step) {
            const currentStep = await this.StickProtocol.getChainStep(this.userId, stickId);
            if (step > currentStep) {
                await this.StickProtocol.ratchetChain(this.userId, stickId, step - currentStep);
            }
        }
    }

    /**
     * The active sticky session of a party the caller already has one for, and its chain step. `exists` is false
     * when the server holds no sticky session of the caller for that party (it answers 404 since server library
     * 1.3.1). The caller then gets a session through `getStickId` for the party (a group: `getStickId([groupId],
     * null, false, 'group')`), which has the server choose the stick id and uploads the caller's sender key to
     * every member who lacks it; `uploadSenderKeys` alone needs a stick id that was chosen that way.
     */
    async getActiveStickId(partyId: string): Promise<{ exists: boolean; stickId: string | null; step: number }> {
        let res;
        try {
            res = await this.post('/api/get-active-stick-id/', { partyId });
        } catch (error) {
            if (isNotFound(error)) return { exists: false, stickId: null, step: 0 };
            throw error;
        }
        const data = expectObject('get-active-stick-id', res.data, 'response');
        if (data.exists === false) return { exists: false, stickId: null, step: 0 };
        return {
            exists: true,
            stickId: expectString('get-active-stick-id', data.stickId, 'stickId'),
            step: optionalNumber('get-active-stick-id', data.step, 'step'),
        };
    }

    /** `userId`, when the caller knows whose one-time id this is, lets a key met in the message be judged against that user's chain. */
    async fetchStandardSenderKey(stickId: string, groupId: string, oneTimeId: string, userId?: string) {
        const keysToFetch = [oneTimeId];
        const response = await this.post('/api/fetch-standard-sks/', { stickId, keysToFetch, groupId });
        const data = expectObject('fetch-standard-sks', response.data, 'response');
        const senderKeys = expectObject('fetch-standard-sks', data.senderKeys, 'senderKeys');

        const senderKey = fetchedStandardKey(senderKeys, oneTimeId);
        if (senderKey !== null) {
            await this.StickProtocol.initStandardGroupSession(oneTimeId, stickId, senderKey, identityKeyIdOf(data, oneTimeId));
            await this.resolvePendingQuietly(userId ? { [oneTimeId]: userId } : {}, stickId);
        }
    }

    /**
     * The value a standard-session sender key is uploaded as: the sealed key with the recipient's identity public
     * key the pairwise session was built against, when the native library can read it from the session record
     * (server library 1.4.0 resolves it to the recipient's identity key id and hands it back with the key, so a
     * recipient that rotated meanwhile opens the key with the right identity key); otherwise the bare key.
     */
    private async standardKeyUpload(oneTimeId: string, stickId: string): Promise<string | { key: string; identityKeyPublic: string }> {
        // The native library answers null when it could not encrypt the key to the member.
        const key = expectString('getSenderKey', await this.StickProtocol.getSenderKey(this.userOneTimeId, oneTimeId, stickId, false), 'sender key');
        let identityKeyPublic: unknown = null;
        if (this.StickProtocol.getRemoteIdentityKey) {
            // A failure to read the session record must not stop the upload: the bare key is what was always sent.
            try { identityKeyPublic = await this.StickProtocol.getRemoteIdentityKey(oneTimeId); } catch { identityKeyPublic = null; }
        }
        return typeof identityKeyPublic === 'string' && identityKeyPublic ? { key, identityKeyPublic } : key;
    }

    /**
     * In mode `enforce` the operation is refused with `IdentityChangedError` before anything is uploaded when a
     * member's identity changed: a key that arrived in a message and the chain does not vouch for, or a one-time
     * session the member opened under a key the user's chain does not reach. The caller's own sender key is sent
     * to nobody until the user accepts the change (`acceptIdentity`) or the member's chain vouches for the key.
     */
    async checkStandardSessionKeys(groupId: string, stickId: string, members: Array<{ id: string; oneTimeId: string }>) {
        const keysToFetch: string[] = [];
        const keysToUpload: { [key: string]: any } = {};
        const others = members.filter((member) => member.id !== this.userId);
        const userIdByOneTimeId: Record<string, string> = {};
        for (const member of others) userIdByOneTimeId[member.oneTimeId] = member.id;

        for (const member of others) {
            await this.checkPairwiseSession(member.id, member.oneTimeId);
            const exists = await this.StickProtocol.sessionExists(member.oneTimeId, stickId);
            if (!exists) {
                keysToFetch.push(member.oneTimeId);
            }
        }

        // Sessions the other side opened were not judged by the bundle path: judge them, and every key that
        // arrived in a message, before this device's sender key is sealed to anyone.
        const statuses = await this.resolvePendingIdentityChanges(userIdByOneTimeId, stickId);
        for (const member of others) {
            const status = statuses[member.oneTimeId] ?? statuses[member.id] ?? (await this.reconcileOneTimeIdentity(member.id, member.oneTimeId, stickId));
            if ((status === 'changed' || status === 'invalid') && this.identityMode === 'enforce') throw new IdentityChangedError(member.id, status);
        }

        if (keysToFetch.length > 0) {
            const response = await this.post('/api/fetch-standard-sks/', { stickId, keysToFetch, groupId });
            const data = expectObject('fetch-standard-sks', response.data, 'response');
            const senderKeys = expectObject('fetch-standard-sks', data.senderKeys, 'senderKeys');

            for (const keyToFetch of keysToFetch) {
                const senderKey = fetchedStandardKey(senderKeys, keyToFetch);
                if (senderKey !== null) {
                    await this.StickProtocol.initStandardGroupSession(keyToFetch, stickId, senderKey, identityKeyIdOf(data, keyToFetch));
                }
            }
        }

        const res = await this.post('/api/fetch-uploaded-sks/', { groupsIds: [groupId], connectionsIds: [], isSticky: false, stickId });
        const uploaded = expectObject('fetch-uploaded-sks', expectObject('fetch-uploaded-sks', res.data, 'response').members, 'members');

        for (const member of others) {
            const entry = uploaded[member.oneTimeId];
            if (!isObject(entry) || !entry.exists) {
                keysToUpload[member.oneTimeId] = await this.standardKeyUpload(member.oneTimeId, stickId);
            }
        }

        if (Object.values(keysToUpload).length > 0) {
            await this.post('/api/upload-standard-sks/', { stickId, keysToUpload });
        }
        // Keys that arrived with the sender keys just installed.
        await this.resolvePendingQuietly(userIdByOneTimeId, stickId, statuses);
    }

    async refreshSignedPreKey() {
        const result = await this.StickProtocol.refreshSignedPreKey();
        if (result) {
            await this.post('/api/update-active-spk/', result);
        }
    }

    /**
     * Rotates the identity key when it is old enough. The native library prepares the new identity key and the
     * signed prekey it signed without activating them; the server activates both in one transaction, and only then
     * are they activated here (`commitIdentityKeyRotation`). A failed upload leaves the device on its current keys.
     */
    async refreshIdentityKey() {
        const result = await this.StickProtocol.refreshIdentityKey();
        if (result) {
            await this.post('/api/update-active-ik/', result);
            await this.StickProtocol.commitIdentityKeyRotation();
        }
    }

    async setUp(token: string, userId: string, userOneTimeId: string) {
        this.token = token;
        this.httpConfig = { headers: { Authorization: token } };
        this.userId = userId;
        this.userOneTimeId = userOneTimeId;
    }
}

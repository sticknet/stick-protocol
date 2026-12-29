import XCTest

/// The identity key chain decision and the trust record on iOS. XEdDSA lives in the C library this target does not
/// link, so the verifier is a fake that recognises signatures of the form `sig(<signer public>|<message>)`; the
/// real verifier is exercised by the instrumented Android tests over the same message format.
final class IdentityChainTests: XCTestCase {

    private func key(_ seed: UInt8) -> Data { Data([0x05] + [UInt8](repeating: seed, count: 32)) }

    private func fakeSignature(signer: Data, message: Data) -> Data {
        return (Data("sig|".utf8) + signer + Data("|".utf8) + message).sha512()
    }

    private lazy var verify: IdentityChain.Verify = { signature, data, publicKey in
        signature == self.fakeSignature(signer: publicKey, message: data)
    }

    private func link(_ id: UInt32, _ publicKey: Data, prev: (id: UInt32, key: Data)?, timestamp: String = "1700000000000") -> IdentityChain.Entry {
        let message = IdentityChain.rotationMessage(keyId: id, publicKey: publicKey, timestamp: timestamp)
        return IdentityChain.Entry(id: id, publicKey: publicKey, prevKeyId: prev?.id,
                                   signature: prev.map { fakeSignature(signer: $0.key, message: message) }, timestamp: timestamp)
    }

    func testRotationMessageIsTheSpecifiedString() {
        let message = IdentityChain.rotationMessage(keyId: 7, publicKey: key(1), timestamp: "1700000000000")
        XCTAssertEqual(String(decoding: message, as: UTF8.self), "stick-ik-rotation|7|" + key(1).base64EncodedString() + "|1700000000000")
    }

    func testTheChainDecisionFollowsTheLinks() {
        let p0 = key(1), p1 = key(2), p2 = key(3), stranger = key(9)
        let e0 = link(1, p0, prev: nil), e1 = link(2, p1, prev: (1, p0)), e2 = link(3, p2, prev: (2, p1))
        let full = [e0, e1, e2]
        XCTAssertTrue(IdentityChain.verify(full, verify: verify))
        XCTAssertEqual(IdentityChain.evaluate(root: nil, lastSeen: nil, chain: [e0], verify: verify), .pinned)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e0], verify: verify), .trusted)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: full, verify: verify), .trusted, "two rotations since pinning")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, chain: full, verify: verify), .trusted)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: p2, chain: full, verify: verify), .trusted, "a rotation whose key already arrived")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, chain: [e1, e2], verify: verify), .trusted, "served from the key last seen")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e2], verify: verify), .changed, "reaches neither root nor last seen")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [link(1, stranger, prev: nil)], verify: verify), .changed)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, pending: stranger, chain: full, verify: verify), .changed, "a key used in a message the chain does not list")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e0, e1, link(3, p2, prev: (2, stranger))], verify: verify), .invalid, "wrong signer")
        XCTAssertEqual(IdentityChain.evaluate(root: nil, lastSeen: nil, chain: [e0, e1, link(3, p2, prev: (2, stranger))], verify: verify), .invalid, "a new contact's chain must verify")
        // A chain ending at the key in use is trusted as it is; a pending key needs the links.
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p2, lastSeenId: 3, chain: [e0, e1, link(3, p2, prev: (2, stranger))], verify: verify), .trusted)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p2, lastSeenId: 3, pending: p1, chain: [e0, e1, link(3, p2, prev: (2, stranger))], verify: verify), .invalid)
        // A branch from the root that bypasses the key in use is a rotation only forward in key id.
        let branch = key(7)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, chain: [e0, link(4, branch, prev: (1, p0))], verify: verify), .trusted)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, chain: [e0, link(2, branch, prev: (1, p0))], verify: verify), .changed, "a key id not above the one in use")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p2, lastSeenId: 3, chain: [e0, e1], verify: verify), .changed, "a rollback")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: nil, chain: [e0, link(2, branch, prev: (1, p0))], verify: verify), .trusted, "id unknown: pinned from a message")
        // The own root for the safety number: the chain must verify and start at the key the device holds.
        XCTAssertEqual(IdentityChain.ownRoot(full, heldPublicKeyOfFirst: p0, verify: verify), p0)
        XCTAssertNil(IdentityChain.ownRoot(full, heldPublicKeyOfFirst: p1, verify: verify), "the device holds another key under the first id")
        XCTAssertNil(IdentityChain.ownRoot(full, heldPublicKeyOfFirst: nil, verify: verify))
        XCTAssertNil(IdentityChain.ownRoot([e0, e1, link(3, p2, prev: (2, stranger))], heldPublicKeyOfFirst: p0, verify: verify))
        XCTAssertNil(IdentityChain.ownRoot([], heldPublicKeyOfFirst: p0, verify: verify))
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e0, link(2, p1, prev: (7, p0))], verify: verify), .invalid, "predecessor id mismatch")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e0, IdentityChain.Entry(id: 2, publicKey: p1, prevKeyId: 1, signature: e1.signature, timestamp: "1")], verify: verify), .invalid, "changed timestamp")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [e0, IdentityChain.Entry(id: 2, publicKey: p1, prevKeyId: 1, signature: nil, timestamp: e1.timestamp)], verify: verify), .invalid, "missing signature")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p0, lastSeenId: 1, chain: [], verify: verify), .invalid)
    }

    func testKeysBeforeTheChainVouchForIncomingMaterialAndForRecordsPinnedBeforeIt() throws {
        let p0 = key(1), p1 = key(2), old = key(7), stranger = key(9)
        let e0 = link(1, p0, prev: nil), e1 = link(2, p1, prev: (1, p0))
        let chain = [e0, e1], broken = [e0, link(2, p1, prev: (1, stranger))]
        // A pending key the chain does not list is a change, unless the server lists it as a key from before the chain.
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: old, chain: chain, verify: verify), .changed)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: old, chain: chain, prior: [old], verify: verify), .trusted)
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: stranger, chain: chain, prior: [old], verify: verify), .changed, "a key the list does not name either")
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: old, chain: broken, prior: [old], verify: verify), .invalid, "the links are still judged")
        // A record pinned to a key from before the chain: the chain is the contact's continuation when the list
        // names the root or the key in use, else a change as before.
        XCTAssertEqual(IdentityChain.evaluate(root: old, lastSeen: old, chain: chain, verify: verify), .changed)
        XCTAssertEqual(IdentityChain.evaluate(root: old, lastSeen: old, chain: chain, prior: [old], verify: verify), .trusted)
        XCTAssertTrue(IdentityChain.continuesFromPrior(root: old, lastSeen: old, lastSeenId: nil, chain: chain, prior: [old], verify: verify))
        XCTAssertFalse(IdentityChain.continuesFromPrior(root: old, lastSeen: old, lastSeenId: nil, chain: chain, prior: [], verify: verify))
        XCTAssertFalse(IdentityChain.continuesFromPrior(root: old, lastSeen: p1, lastSeenId: nil, chain: chain, prior: [old], verify: verify), "a chain that reaches the key in use needs no continuation")
        // A record a chain has confirmed (its key id known) is anchored to that chain: a list naming its root is a
        // change, else a server could re-root any contact by calling the pinned root a key from before the chain.
        XCTAssertEqual(IdentityChain.evaluate(root: old, lastSeen: old, lastSeenId: 5, chain: chain, prior: [old], verify: verify), .changed)
        XCTAssertFalse(IdentityChain.continuesFromPrior(root: old, lastSeen: old, lastSeenId: 5, chain: chain, prior: [old], verify: verify))
        XCTAssertEqual(IdentityChain.evaluate(root: p0, lastSeen: p1, lastSeenId: 2, pending: old, chain: chain, prior: [old], verify: verify), .trusted, "the pending-key case does not depend on the id")
        XCTAssertTrue(IdentityChain.pendingVouchedByPriorOnly(pending: old, chain: chain, prior: [old]))
        XCTAssertFalse(IdentityChain.pendingVouchedByPriorOnly(pending: p1, chain: chain, prior: [p1]), "a key the chain lists is the chain's word")
        XCTAssertFalse(IdentityChain.pendingVouchedByPriorOnly(pending: stranger, chain: chain, prior: [old]))
        XCTAssertFalse(IdentityChain.pendingVouchedByPriorOnly(pending: nil, chain: chain, prior: [old]))
        XCTAssertEqual(IdentityChain.evaluate(root: old, lastSeen: old, chain: chain, prior: [stranger], verify: verify), .changed, "a list naming another key is not the record's")
        XCTAssertEqual(IdentityChain.evaluate(root: old, lastSeen: old, chain: broken, prior: [old], verify: verify), .invalid, "a continuation must verify too")
        XCTAssertFalse(IdentityChain.continuesFromPrior(root: old, lastSeen: old, lastSeenId: nil, chain: broken, prior: [old], verify: verify))
        XCTAssertFalse(IdentityChain.continuesFromPrior(root: nil, lastSeen: nil, lastSeenId: nil, chain: chain, prior: [old], verify: verify))
        // Parsing: the public key alone is read, and it must be a serialized identity key.
        XCTAssertEqual(try IdentityChain.parsePrior([["id": 100, "public": old.base64EncodedString(), "timestamp": "1"]]), [old])
        XCTAssertEqual(try IdentityChain.parsePrior(nil), [])
        XCTAssertThrowsError(try IdentityChain.parsePrior([["id": 1, "public": Data(repeating: 1, count: 32).base64EncodedString()]]))
        XCTAssertThrowsError(try IdentityChain.parsePrior([["id": 1]]))
    }

    func testParsingAcceptsBothSpellingsAndRefusesMalformedLinks() throws {
        let p0 = key(1), p1 = key(2)
        let e1 = link(2, p1, prev: (1, p0))
        let camel: [[String: Any]] = [["id": 1, "public": p0.base64EncodedString(), "prevKeyId": NSNull(), "signature": NSNull(), "timestamp": "1700000000000"],
                                      ["id": 2, "public": p1.base64EncodedString(), "prevKeyId": 1, "signature": e1.signature!.base64EncodedString(), "timestamp": 1700000000000]]
        let parsed = try IdentityChain.parse(camel)
        XCTAssertEqual(parsed, [link(1, p0, prev: nil), e1])
        var snake = camel
        snake[1]["prev_key_id"] = snake[1].removeValue(forKey: "prevKeyId")
        XCTAssertEqual(try IdentityChain.parse(snake), parsed)
        XCTAssertThrowsError(try IdentityChain.parse([["id": 1, "public": Data(count: 32).base64EncodedString()]]), "a 32-byte key is not a serialized identity key")
        XCTAssertThrowsError(try IdentityChain.parse([["public": p0.base64EncodedString()]]), "no id")
        XCTAssertThrowsError(try IdentityChain.parse([["id": 1, "public": p0.base64EncodedString(), "signature": "AAAA"]]), "a signature that is not 64 bytes")
        XCTAssertThrowsError(try IdentityChain.parse([["id": 1, "public": p0.base64EncodedString(), "prevKeyId": "one"]]))
    }

    func testTheStoredRecordReadsBareKeysFromBeforeChaining() {
        let bare = key(4)
        let legacy = ContactIdentity(stored: bare as NSData)
        XCTAssertEqual(legacy?.root, bare)
        XCTAssertEqual(legacy?.lastSeen, bare)
        XCTAssertNil(legacy?.pending)
        XCTAssertFalse(legacy?.verified ?? true)
        var record = ContactIdentity(root: key(1), lastSeen: key(2), lastSeenId: 9, pending: key(3), verified: true)
        let roundTrip = ContactIdentity(stored: record.stored as NSDictionary)
        XCTAssertEqual(roundTrip?.root, key(1))
        XCTAssertEqual(roundTrip?.lastSeen, key(2))
        XCTAssertEqual(roundTrip?.lastSeenId, 9)
        XCTAssertNil(legacy?.lastSeenId)
        XCTAssertEqual(roundTrip?.pending, key(3))
        XCTAssertEqual(roundTrip?.verified, true)
        record.pending = nil
        XCTAssertNil(record.stored["pending"])
        XCTAssertNil(ContactIdentity(stored: ["lastSeen": key(2)] as NSDictionary), "a record without a root is not one")
        XCTAssertNil(ContactIdentity(stored: nil))
    }

    func testTheSafetyNumberIsSixtyDigitsAndSymmetric() {
        let me = "5a71cdda-77d0-40ab-b232-289888062562", them = "9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
        let half = IdentityChain.fingerprint(rootPublicKey: key(1), userId: me)
        XCTAssertEqual(half.count, 30)
        XCTAssertTrue(half.allSatisfy { $0.isNumber })
        let number = IdentityChain.safetyNumber(myRoot: key(1), myUserId: me, theirRoot: key(2), theirUserId: them)
        XCTAssertEqual(number.count, 60)
        XCTAssertEqual(number, IdentityChain.safetyNumber(myRoot: key(2), myUserId: them, theirRoot: key(1), theirUserId: me))
        XCTAssertNotEqual(number, IdentityChain.safetyNumber(myRoot: key(3), myUserId: me, theirRoot: key(2), theirUserId: them))
        XCTAssertNotEqual(half, IdentityChain.fingerprint(rootPublicKey: key(1), userId: them), "the user id is part of the hash")
        // The digits match the Android derivation: SHA-512 over key then user id, 5-byte groups mod 100000.
        let hash = (key(1) + Data(me.utf8)).sha512()
        var expected = ""
        for group in 0..<6 {
            var chunk: UInt64 = 0
            for i in 0..<5 { chunk = (chunk << 8) | UInt64(hash[group * 5 + i]) }
            expected += String(format: "%05d", chunk % 100000)
        }
        XCTAssertEqual(half, expected)
    }
}

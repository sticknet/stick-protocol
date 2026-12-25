import XCTest

/// Tests for the parts of the library that need neither libsignal nor the database. They compile the library's
/// `StickProtocolCore.swift` into the test target directly, which is what lets them run on an arm64 simulator.
final class StickProtocolCoreTests: XCTestCase {

    private func randomData(_ count: Int) -> Data {
        return Data((0..<count).map { _ in UInt8.random(in: 0...255) })
    }

    // MARK: Password-based encryption

    func testPasswordEncryptionRoundTripsAndHasTheStoredShape() throws {
        let key = randomData(32)
        let encrypted = try PasswordCrypto.encrypt(key, password: "correct horse")
        let cipher = try XCTUnwrap(Data(base64Encoded: encrypted.cipher))
        let salt = try XCTUnwrap(Data(base64Encoded: encrypted.salt))
        XCTAssertEqual(salt.count, 32)
        // IV, then the 32-byte key padded to a whole extra block.
        XCTAssertEqual(cipher.count, 16 + 48)

        let decrypted = try PasswordCrypto.decrypt(cipherBase64: encrypted.cipher, saltBase64: encrypted.salt, password: "correct horse")
        XCTAssertEqual(decrypted, key)
    }

    func testMalformedCiphertextIsRefusedNotTrapped() {
        let salt = randomData(32).base64EncodedString()
        for bad in ["", "not base64!", randomData(16).base64EncodedString(), randomData(20).base64EncodedString(), randomData(33).base64EncodedString()] {
            XCTAssertThrowsError(try PasswordCrypto.decrypt(cipherBase64: bad, saltBase64: salt, password: "p"), "accepted \(bad.count) chars") { error in
                guard case SPError.malformedInput = error else { return XCTFail("wrong error \(error)") }
            }
        }
        let good = try! PasswordCrypto.encrypt(randomData(32), password: "p")
        XCTAssertThrowsError(try PasswordCrypto.decrypt(cipherBase64: good.cipher, saltBase64: "%%%", password: "p"))
        XCTAssertThrowsError(try PasswordCrypto.decrypt(cipherBase64: good.cipher, saltBase64: "", password: "p"))
    }

    func testPasswordHashIsDeterministicPerSalt() throws {
        let salt = randomData(32)
        let first = try PasswordCrypto.passwordHash(password: "pw", salt: salt)
        let second = try PasswordCrypto.passwordHash(password: "pw", salt: salt)
        XCTAssertEqual(first, second)
        XCTAssertEqual(try XCTUnwrap(Data(base64Encoded: first)).count, 32)
        XCTAssertNotEqual(first, try PasswordCrypto.passwordHash(password: "pw", salt: randomData(32)))
        XCTAssertNotEqual(first, try PasswordCrypto.passwordHash(password: "pw2", salt: salt))
    }

    // MARK: Concatenated secrets

    func testFileSecretParsesOnlyTheExactShape() {
        let key = randomData(64), digest = randomData(32)
        let secret = key.base64EncodedString() + digest.base64EncodedString()
        XCTAssertEqual(secret.count, FileSecret.length)
        let parsed = FileSecret.parse(secret)
        XCTAssertEqual(parsed?.key, key)
        XCTAssertEqual(parsed?.digest, digest)

        XCTAssertNil(FileSecret.parse(""))
        XCTAssertNil(FileSecret.parse(String(secret.dropLast())))
        XCTAssertNil(FileSecret.parse(secret + "A"))
        XCTAssertNil(FileSecret.parse(String(repeating: "!", count: FileSecret.length)))
    }

    func testStickyKeyMaterialParsesOnlyTheExactShape() {
        let chain = randomData(32), priv = randomData(32), pub = randomData(33)
        let key = chain.base64EncodedString() + priv.base64EncodedString() + pub.base64EncodedString()
        XCTAssertEqual(key.count, StickyKeyMaterial.length)
        let parsed = StickyKeyMaterial.parse(key)
        XCTAssertEqual(parsed?.chainKey, chain)
        XCTAssertEqual(parsed?.signaturePrivateKey, priv)
        XCTAssertEqual(parsed?.signaturePublicKey, pub)

        XCTAssertNil(StickyKeyMaterial.parse(String(key.dropFirst())))
        // Right length, wrong decoded sizes: three 32-byte parts.
        XCTAssertNil(StickyKeyMaterial.parse(chain.base64EncodedString() + priv.base64EncodedString() + randomData(32).base64EncodedString() + "="))
    }

    // MARK: Chain synchronisation

    func testLocalChainWinsOnlyWhenAtOrBeyondTheServerStepForTheSameKey() {
        XCTAssertFalse(ChainSync.keepLocal(localKeyId: nil, localIteration: 0, serverKeyId: 7, serverStep: 0), "no local record")
        XCTAssertTrue(ChainSync.keepLocal(localKeyId: 7, localIteration: 10, serverKeyId: 7, serverStep: 5), "server behind")
        XCTAssertTrue(ChainSync.keepLocal(localKeyId: 7, localIteration: 10, serverKeyId: 7, serverStep: 10), "server equal")
        XCTAssertFalse(ChainSync.keepLocal(localKeyId: 7, localIteration: 10, serverKeyId: 7, serverStep: 11), "server ahead")
        XCTAssertFalse(ChainSync.keepLocal(localKeyId: 8, localIteration: 10, serverKeyId: 7, serverStep: 5), "another key")
    }

    // MARK: Bundle re-encryption

    private func entry(_ id: Int, _ key: Data, _ password: String) throws -> [String: Any] {
        let encrypted = try PasswordCrypto.encrypt(key, password: password)
        return ["id": id, "cipher": encrypted.cipher, "salt": encrypted.salt, "public": "ignored", "active": true]
    }

    /// The generic reseal driven with the v1 primitives on both sides: what the library did before 1.4.0, kept
    /// here to test the bundle handling (ids, shape, ownership) apart from the format.
    private func reencryptV1(bundle: [String: Any], currentPassword: String, newPassword: String,
                             keyMatches: ((Data, Data) -> Bool)? = nil, progress: (([String: Any]) -> Void)?) throws -> [String: Any] {
        return try KeyBundleReencryption.reseal(
            bundle: bundle,
            open: { cipher, salt, _, _ in try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: currentPassword) },
            seal: { key, _, _ in try PasswordCrypto.encrypt(key, password: newPassword) },
            keyMatches: keyMatches, progress: progress)
    }

    func testBundleIsReEncryptedPerGroupWithIdsPreserved() throws {
        let keys = (0..<4).map { _ in randomData(32) }
        let bundle: [String: Any] = [
            "preKeys": [try entry(1, keys[0], "old"), try entry(2, keys[1], "old")],
            "signedPreKeys": [try entry(3, keys[2], "old")],
            "identityKeys": [try entry(4, keys[3], "old")],
        ]
        var events = [[String: Any]]()
        let result = try reencryptV1(bundle: bundle, currentPassword: "old", newPassword: "new") { events.append($0) }

        let preKeys = try XCTUnwrap(result["preKeys"] as? [[String: Any]])
        let signed = try XCTUnwrap(result["signedPreKeys"] as? [[String: Any]])
        let identity = try XCTUnwrap(result["identityKeys"] as? [[String: Any]])
        XCTAssertEqual(preKeys.count, 2)
        XCTAssertEqual(signed.count, 1)
        XCTAssertEqual(identity.count, 1)
        XCTAssertEqual(preKeys[0]["id"] as? UInt32, 1)
        XCTAssertEqual(identity[0]["id"] as? UInt32, 4)
        XCTAssertEqual(Set(preKeys[0].keys), ["id", "cipher", "salt"])
        XCTAssertNotEqual(preKeys[0]["cipher"] as? String, (bundle["preKeys"] as? [[String: Any]])?[0]["cipher"] as? String)
        let decrypted = try PasswordCrypto.decrypt(cipherBase64: try XCTUnwrap(identity[0]["cipher"] as? String),
                                                   saltBase64: try XCTUnwrap(identity[0]["salt"] as? String), password: "new")
        XCTAssertEqual(decrypted, keys[3])
        XCTAssertEqual(events.count, 4)
        XCTAssertEqual(events.last?["progress"] as? Int, 4)
        XCTAssertEqual(events.last?["total"] as? Int, 4)
    }

    func testMalformedBundleProducesNothing() throws {
        XCTAssertThrowsError(try reencryptV1(bundle: ["preKeys": []], currentPassword: "a", newPassword: "b", progress: nil))
        let missingSalt: [String: Any] = ["preKeys": [["id": 1, "cipher": "AAAA"]], "signedPreKeys": [], "identityKeys": []]
        XCTAssertThrowsError(try reencryptV1(bundle: missingSalt, currentPassword: "a", newPassword: "b", progress: nil))
        let shortCipher: [String: Any] = ["preKeys": [["id": 1, "cipher": randomData(16).base64EncodedString(), "salt": randomData(32).base64EncodedString()]],
                                          "signedPreKeys": [], "identityKeys": []]
        XCTAssertThrowsError(try reencryptV1(bundle: shortCipher, currentPassword: "a", newPassword: "b", progress: nil))
    }

    // MARK: Bridged values

    func testBridgedNumbersAreAcceptedInEverySpellingAndRefusedOutOfRange() {
        XCTAssertEqual(spUInt32(7), 7)
        XCTAssertEqual(spUInt32(NSNumber(value: 7)), 7)
        XCTAssertEqual(spUInt32(7.0), 7)
        XCTAssertEqual(spUInt32("7"), 7)
        XCTAssertEqual(spUInt32(UInt32.max), UInt32.max)
        XCTAssertNil(spUInt32(-1))
        XCTAssertNil(spUInt32(7.5))
        XCTAssertNil(spUInt32(Int64(UInt32.max) + 1))
        XCTAssertNil(spUInt32("seven"))
        XCTAssertNil(spUInt32(nil))

        XCTAssertEqual(spInt64("1700000000000"), 1_700_000_000_000)
        XCTAssertEqual(spInt64(1_700_000_000_000), 1_700_000_000_000)
        XCTAssertNil(spInt64("later"))

        XCTAssertEqual(spBool(true), true)
        XCTAssertEqual(spBool(NSNumber(value: false)), false)
        XCTAssertEqual(spBool(1), true)
        XCTAssertNil(spBool("yes"))

        XCTAssertEqual(spBase64("AAEC"), Data([0, 1, 2]))
        XCTAssertNil(spBase64("***"))
        XCTAssertNil(spBase64(3))
    }

    // MARK: Padding and key checks added after review

    func testInvalidPaddingIsRefusedInsteadOfReturningGarbage() throws {
        XCTAssertEqual(try PasswordCrypto.removePKCS7Padding([1, 2, 3] + [UInt8](repeating: 13, count: 13)), Data([1, 2, 3]))
        XCTAssertEqual(try PasswordCrypto.removePKCS7Padding([UInt8](repeating: 16, count: 16)), Data())
        for bad: [UInt8] in [[], [0], [UInt8](repeating: 17, count: 17), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 3, 3],
                            [UInt8](repeating: 9, count: 8), [1, 2, 3] + [UInt8](repeating: 13, count: 12) + [12]] {
            XCTAssertThrowsError(try PasswordCrypto.removePKCS7Padding(bad), "accepted \(bad)") { error in
                guard case SPError.cryptoFailure = error else { return XCTFail("wrong error \(error)") }
            }
        }
    }

    func testWrongPasswordIsDetectedByThePaddingAlmostAlways() throws {
        // Without authentication the format cannot promise detection; PKCS#7 checking gives 255 in 256. Over 40
        // attempts, at least 35 must fail (the chance of fewer is below one in ten thousand).
        let key = randomData(32)
        var refused = 0
        for i in 0..<40 {
            let encrypted = try PasswordCrypto.encrypt(key, password: "right")
            if (try? PasswordCrypto.decrypt(cipherBase64: encrypted.cipher, saltBase64: encrypted.salt, password: "wrong\(i)")) == nil {
                refused += 1
            }
        }
        XCTAssertGreaterThanOrEqual(refused, 35)
    }

    func testBundleReencryptionChecksKeyLengthAndOwnership() throws {
        let key = randomData(32)
        let entryWithPublic: [String: Any] = {
            let encrypted = try! PasswordCrypto.encrypt(key, password: "pw")
            return ["id": 1, "cipher": encrypted.cipher, "salt": encrypted.salt, "public": randomData(33).base64EncodedString()]
        }()
        let bundle: [String: Any] = ["preKeys": [entryWithPublic], "signedPreKeys": [], "identityKeys": []]

        // The ownership check is supplied by the caller; a refusing check blocks the entry, an accepting one passes it.
        XCTAssertThrowsError(try reencryptV1(bundle: bundle, currentPassword: "pw", newPassword: "new", keyMatches: { _, _ in false }, progress: nil))
        XCTAssertNoThrow(try reencryptV1(bundle: bundle, currentPassword: "pw", newPassword: "new", keyMatches: { _, _ in true }, progress: nil))

        // A `public` that is present but not a 33-byte base64 key is a damaged row: refused, not skipped.
        for badPublic: Any in ["not base64!", randomData(32).base64EncodedString(), 7] {
            var damaged = entryWithPublic; damaged["public"] = badPublic
            XCTAssertThrowsError(try reencryptV1(bundle: ["preKeys": [damaged], "signedPreKeys": [], "identityKeys": []], currentPassword: "pw", newPassword: "new", keyMatches: { _, _ in true }, progress: nil), "accepted public \(badPublic)")
        }
        var absent = entryWithPublic; absent.removeValue(forKey: "public")
        XCTAssertNoThrow(try reencryptV1(bundle: ["preKeys": [absent], "signedPreKeys": [], "identityKeys": []], currentPassword: "pw", newPassword: "new", keyMatches: { _, _ in false }, progress: nil), "a missing public key stays optional")
        // A key that is not a 32-byte scalar is refused whatever the check says.
        let shortKey = try PasswordCrypto.encrypt(randomData(16), password: "pw")
        let shortBundle: [String: Any] = ["preKeys": [["id": 2, "cipher": shortKey.cipher, "salt": shortKey.salt]], "signedPreKeys": [], "identityKeys": []]
        XCTAssertThrowsError(try reencryptV1(bundle: shortBundle, currentPassword: "pw", newPassword: "new", keyMatches: { _, _ in true }, progress: nil))
    }
}

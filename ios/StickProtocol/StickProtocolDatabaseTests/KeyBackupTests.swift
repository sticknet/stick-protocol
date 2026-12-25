import XCTest

/// Backup format v2 (server/KEY_BACKUP.md) on iOS: the primitives against the shared test vectors
/// (server/tests/key_backup_vectors.json, embedded below so the test target needs no bundle resource), the format
/// dispatch, and the generic reseal of a bundle in both formats.
final class KeyBackupTests: XCTestCase {

    private static let vectorsJSON = #"""
{
  "document": "KEY_BACKUP.md",
  "note": "Inputs that an implementation draws at random (salts, nonces, IVs) are fixed here for reproducibility; an implementation checks that it decrypts these ciphers to plaintext and that, with the same fixed inputs, it produces the same bytes.",
  "vectors": [
    {
      "name": "v2 identity key, parameter set 0x01",
      "format": 2,
      "password": "correct horse battery staple",
      "user_id": "5a71cdda-77d0-40ab-b232-289888062562",
      "key_type": "ik",
      "key_id": 3,
      "backup_salt": "AWwPXevBmr31hIiRZb+jy+AvB0wtu9JJwyBjJC3EkOE=",
      "parameter_set": 1,
      "argon2id": {
        "memory_cost": 65536,
        "time_cost": 3,
        "parallelism": 4,
        "hash_length": 32,
        "version": 19
      },
      "master": "6X62A9Tg+UrH2Cpczqbtdn3r3ngoL46oWHQt7AYjxoI=",
      "hkdf_info": "stick-kek-v2",
      "kek": "d4j71EPcLDLy2xVhJ78BsdVBHhMwYQ9T6Vi6d3i9YCM=",
      "aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|ik|3",
      "nonce": "f0ngV2j9CjiA+FyQ",
      "plaintext": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
      "cipher": "AgF/SeBXaP0KOID4XJBj9YkKktKuKBYA84KQcAR8sRTRer7s+Q9oMVc9cpHAjgD3A9HuVOA/Qr7WKbEvAko=",
      "salt": "AWwPXevBmr31hIiRZb+jy+AvB0wtu9JJwyBjJC3EkOE=",
      "tampered": {
        "other_key_id_aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|ik|4",
        "bit_flipped_cipher": "AgF/SeBXaP0KOID4XJBj9YkKktKuKBYA84KQcAR8sRTRer7s+Q9oMVc9cpHAjgD3A9HuVOA/Qr7WKbEvAks="
      }
    },
    {
      "name": "v2 prekey 7, parameter set 0x01, same account",
      "format": 2,
      "password": "correct horse battery staple",
      "user_id": "5a71cdda-77d0-40ab-b232-289888062562",
      "key_type": "pk",
      "key_id": 7,
      "backup_salt": "AWwPXevBmr31hIiRZb+jy+AvB0wtu9JJwyBjJC3EkOE=",
      "parameter_set": 1,
      "argon2id": {
        "memory_cost": 65536,
        "time_cost": 3,
        "parallelism": 4,
        "hash_length": 32,
        "version": 19
      },
      "master": "6X62A9Tg+UrH2Cpczqbtdn3r3ngoL46oWHQt7AYjxoI=",
      "hkdf_info": "stick-kek-v2",
      "kek": "d4j71EPcLDLy2xVhJ78BsdVBHhMwYQ9T6Vi6d3i9YCM=",
      "aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|pk|7",
      "nonce": "aNbgU8gE+T+oebhN",
      "plaintext": "WkYuKPK/hDCC73k6/URT6TLTHEEhFZhWqLENCZibl5c=",
      "cipher": "AgFo1uBTyAT5P6h5uE2dla8AwEfaSqx7VUYfPwGt84qjqUbDsLCg6xAGl3jpCLqHr1IE9UX7szCPthySdRU=",
      "salt": "AWwPXevBmr31hIiRZb+jy+AvB0wtu9JJwyBjJC3EkOE=",
      "tampered": {
        "other_key_id_aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|pk|8",
        "bit_flipped_cipher": "AgFo1uBTyAT5P6h5uE2dla8AwEfaSqx7VUYfPwGt84qjqUbDsLCg6xAGl3jpCLqHr1IE9UX7szCPthySdRQ="
      }
    },
    {
      "name": "v2 signed prekey, parameter set 0x02",
      "format": 2,
      "password": "correct horse battery staple",
      "user_id": "5a71cdda-77d0-40ab-b232-289888062562",
      "key_type": "spk",
      "key_id": 12,
      "backup_salt": "Fy/qTVKX6/7D3XD/168FYKQU2J5ssGzRsiBolSnKqkw=",
      "parameter_set": 2,
      "argon2id": {
        "memory_cost": 32768,
        "time_cost": 4,
        "parallelism": 4,
        "hash_length": 32,
        "version": 19
      },
      "master": "n3qPFMwaRGaQURZmgEjkv1yjC4laaJf3Mt868mZdQDs=",
      "hkdf_info": "stick-kek-v2",
      "kek": "rDp+GSV86SZSd/gkb0pDlDcLqHeJAppKwODxHysQhMg=",
      "aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|spk|12",
      "nonce": "p2X0dCzB4Mr4uTSR",
      "plaintext": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
      "cipher": "AgKnZfR0LMHgyvi5NJH8FhohdXUrh2PJaCGuMtj6dQ0vyte6yeu318YB3Gp+tZP46VORjWpfW3vD47CBc9g=",
      "salt": "Fy/qTVKX6/7D3XD/168FYKQU2J5ssGzRsiBolSnKqkw=",
      "tampered": {
        "other_key_id_aad": "stick-key-v2|5a71cdda-77d0-40ab-b232-289888062562|spk|13",
        "bit_flipped_cipher": "AgKnZfR0LMHgyvi5NJH8FhohdXUrh2PJaCGuMtj6dQ0vyte6yeu318YB3Gp+tZP46VORjWpfW3vD47CBc9k="
      }
    },
    {
      "name": "v1 identity key",
      "format": 1,
      "password": "correct horse battery staple",
      "argon2id": {
        "memory_cost": 4096,
        "time_cost": 3,
        "parallelism": 2,
        "hash_length": 32,
        "version": 19
      },
      "key": "pKmHeeVCwY+td6XpSJmiqihwVTavaNzmM0D5ySXY4qw=",
      "iv": "YXFR/xv905WV/wIIgrilCw==",
      "plaintext": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
      "cipher": "YXFR/xv905WV/wIIgrilC182fIfjms+I5c4bkpGmPc88AkBMJK3FhLo5Ud6wom6PnPWZnqiv9PknPGvYmeHEFQ==",
      "salt": "xcOSMZutEEMCkonyoJHQeJj8jyZo3uxuJdwtHCt+U4Q="
    }
  ]
}
"""#

    private struct Vector {
        let name: String
        let format: Int
        let password: String
        let raw: [String: Any]
        subscript(_ key: String) -> String { return raw[key] as! String }
        func data(_ key: String) -> Data { return Data(base64Encoded: self[key])! }
    }

    private func vectors() throws -> [Vector] {
        let object = try JSONSerialization.jsonObject(with: Data(Self.vectorsJSON.utf8)) as! [String: Any]
        return (object["vectors"] as! [[String: Any]]).map {
            Vector(name: $0["name"] as! String, format: $0["format"] as! Int, password: $0["password"] as! String, raw: $0)
        }
    }

    private func randomData(_ count: Int) -> Data {
        return Data((0..<count).map { _ in UInt8.random(in: 0...255) })
    }

    func testVectorsDeriveSealAndOpenToTheSharedBytes() throws {
        var checked = 0
        for v in try vectors() where v.format == 2 {
            let salt = v.data("backup_salt")
            let set = UInt8(v.raw["parameter_set"] as! Int)
            let master = try KeyBackup.master(password: v.password, salt: salt, parameterSet: set)
            XCTAssertEqual(master, v.data("master"), v.name)
            let kek = try KeyBackup.kek(master: master)
            XCTAssertEqual(kek, v.data("kek"), v.name)
            let aad = KeyBackup.keyAad(userId: v["user_id"], keyType: v["key_type"], keyId: UInt32(v.raw["key_id"] as! Int))
            XCTAssertEqual(String(decoding: aad, as: UTF8.self), v["aad"])
            let sealed = try KeyBackup.seal(kek: kek, parameterSet: set, plaintext: v.data("plaintext"), aad: aad, nonce: v.data("nonce"))
            XCTAssertEqual(sealed.base64EncodedString(), v["cipher"], v.name)
            XCTAssertEqual(try KeyBackup.open(kek: kek, cipher: sealed, aad: aad), v.data("plaintext"))
            XCTAssertEqual(KeyBackup.format(of: v["cipher"]), .v2(parameterSet: set))
            let tampered = v.raw["tampered"] as! [String: String]
            XCTAssertThrowsError(try KeyBackup.open(kek: kek, cipher: sealed, aad: Data(tampered["other_key_id_aad"]!.utf8)), "\(v.name): opened under another slot")
            XCTAssertThrowsError(try KeyBackup.open(kek: kek, cipher: Data(base64Encoded: tampered["bit_flipped_cipher"]!)!, aad: aad), "\(v.name): a flipped bit opened")
            checked += 1
        }
        XCTAssertEqual(checked, 3)
    }

    func testTheV1VectorStillDecryptsThroughTheOldPath() throws {
        for v in try vectors() where v.format == 1 {
            XCTAssertEqual(KeyBackup.format(of: v["cipher"]), .v1)
            XCTAssertEqual(try PasswordCrypto.decrypt(cipherBase64: v["cipher"], saltBase64: v["salt"], password: v.password), v.data("plaintext"))
        }
    }

    func testFormatsAreToldApartByLengthAndMarker() {
        var v1 = Data(count: 64); v1[0] = 0x02   // a v1 cipher whose IV happens to start with the marker
        XCTAssertEqual(KeyBackup.format(of: v1.base64EncodedString()), .v1)
        var v2 = Data(count: 62); v2[0] = 0x02; v2[1] = 0x01
        XCTAssertEqual(KeyBackup.format(of: v2.base64EncodedString()), .v2(parameterSet: 0x01))
        v2[1] = 0x09
        XCTAssertEqual(KeyBackup.format(of: v2.base64EncodedString()), .unknown)
        XCTAssertEqual(KeyBackup.format(of: Data(count: 61).base64EncodedString()), .unknown)
        XCTAssertEqual(KeyBackup.format(of: "not base64"), .unknown)
        XCTAssertEqual(KeyBackup.format(of: nil), .unknown)
    }

    func testASealedKeyOpensOnlyUnderItsSlotAndKey() throws {
        let kek = randomData(32), key = randomData(32)
        let sealed = try KeyBackup.seal(kek: kek, parameterSet: KeyBackup.parameterSet64MiB, plaintext: key, aad: KeyBackup.keyAad(userId: "u", keyType: "pk", keyId: 7))
        XCTAssertEqual(sealed.count, KeyBackup.v2KeyCipherLength)
        XCTAssertEqual(try KeyBackup.open(kek: kek, cipher: sealed, aad: KeyBackup.keyAad(userId: "u", keyType: "pk", keyId: 7)), key)
        for wrong in [KeyBackup.keyAad(userId: "u", keyType: "pk", keyId: 8), KeyBackup.keyAad(userId: "u", keyType: "ik", keyId: 7), KeyBackup.keyAad(userId: "v", keyType: "pk", keyId: 7)] {
            XCTAssertThrowsError(try KeyBackup.open(kek: kek, cipher: sealed, aad: wrong))
        }
        XCTAssertThrowsError(try KeyBackup.open(kek: randomData(32), cipher: sealed, aad: KeyBackup.keyAad(userId: "u", keyType: "pk", keyId: 7)))
        XCTAssertThrowsError(try KeyBackup.open(kek: kek, cipher: Data(count: 10), aad: Data())) { error in
            guard case SPError.malformedInput = error else { return XCTFail("wrong error \(error)") }
        }
        XCTAssertTrue(KeyBackup.isKnownParameterSet(KeyBackup.chooseParameterSet()))
    }

    func testABundleInBothFormatsIsResealedInV2UnderOneSaltAndRefusedAsAWhole() throws {
        let password = "correct horse", userId = "user-1"
        let oldSalt = randomData(32)
        let oldKek = try KeyBackup.deriveKek(password: password, salt: oldSalt, parameterSet: KeyBackup.parameterSet32MiB)
        let keys = (0..<3).map { _ in randomData(32) }
        let v1 = try PasswordCrypto.encrypt(keys[0], password: password)
        let v2 = try KeyBackup.seal(kek: oldKek, parameterSet: KeyBackup.parameterSet32MiB, plaintext: keys[1], aad: KeyBackup.keyAad(userId: userId, keyType: "spk", keyId: 1))
        let v2ik = try KeyBackup.seal(kek: oldKek, parameterSet: KeyBackup.parameterSet32MiB, plaintext: keys[2], aad: KeyBackup.keyAad(userId: userId, keyType: "ik", keyId: 1))
        let bundle: [String: Any] = [
            "preKeys": [["id": 5, "cipher": v1.cipher, "salt": v1.salt]],
            "signedPreKeys": [["id": 1, "cipher": v2.base64EncodedString(), "salt": oldSalt.base64EncodedString()]],
            "identityKeys": [["id": 1, "cipher": v2ik.base64EncodedString(), "salt": oldSalt.base64EncodedString()]],
        ]
        let state = KeyBundleReencryption.backupState(of: bundle)
        XCTAssertEqual(state.saltBase64, oldSalt.base64EncodedString())
        XCTAssertEqual(state.parameterSet, KeyBackup.parameterSet32MiB)
        XCTAssertTrue(state.anyV1)

        let newSalt = randomData(32)
        let newKek = try KeyBackup.deriveKek(password: password, salt: newSalt, parameterSet: KeyBackup.parameterSet32MiB)
        func open(_ cipher: String, _ salt: String, _ keyType: String, _ id: UInt32) throws -> Data {
            switch KeyBackup.format(of: cipher) {
            case .v1: return try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: password)
            case .v2(let set):
                let kek = try KeyBackup.deriveKek(password: password, salt: Data(base64Encoded: salt)!, parameterSet: set)
                return try KeyBackup.open(kek: kek, cipher: Data(base64Encoded: cipher)!, aad: KeyBackup.keyAad(userId: userId, keyType: keyType, keyId: id))
            case .unknown: throw SPError.malformedInput("unknown")
            }
        }
        func seal(_ key: Data, _ keyType: String, _ id: UInt32) throws -> (cipher: String, salt: String) {
            let sealed = try KeyBackup.seal(kek: newKek, parameterSet: KeyBackup.parameterSet32MiB, plaintext: key, aad: KeyBackup.keyAad(userId: userId, keyType: keyType, keyId: id))
            return (sealed.base64EncodedString(), newSalt.base64EncodedString())
        }
        var progress = [Int]()
        let result = try KeyBundleReencryption.reseal(bundle: bundle, open: open, seal: seal, progress: { progress.append($0["progress"] as! Int) })
        XCTAssertEqual(progress, [1, 2, 3])
        let pk = (result["preKeys"] as! [[String: Any]])[0]
        XCTAssertEqual(pk["id"] as? UInt32, 5)
        XCTAssertEqual(KeyBackup.format(of: pk["cipher"] as? String), .v2(parameterSet: KeyBackup.parameterSet32MiB))
        XCTAssertEqual(pk["salt"] as? String, newSalt.base64EncodedString())
        XCTAssertEqual(try KeyBackup.open(kek: newKek, cipher: Data(base64Encoded: pk["cipher"] as! String)!, aad: KeyBackup.keyAad(userId: userId, keyType: "pk", keyId: 5)), keys[0])
        XCTAssertEqual(KeyBundleReencryption.backupState(of: result).anyV1, false)

        // One row that does not open refuses the whole bundle.
        var broken = bundle
        broken["identityKeys"] = [["id": 1, "cipher": v2ik.base64EncodedString(), "salt": randomData(32).base64EncodedString()]]
        XCTAssertThrowsError(try KeyBundleReencryption.reseal(bundle: broken, open: open, seal: seal, progress: nil))
    }
}

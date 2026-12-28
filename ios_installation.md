# iOS installation guide

Since 1.3.3 the library is consumed as the `StickProtocolLib` pod, built from this repository at a tag: see
"Consuming the library as a pod" below, which is the route Sticknet's own app takes. The steps that follow add the
sources to a project by hand instead, for projects that prefer that; both routes need the Podfile entries and the
database setup described here.

1. Clone the Stick Protocol repository (outside of your project directory):

```
git clone git@github.com:sticknet/stick-protocol.git
```

2. Drag and drop the directory `stick-protocol/ios/StickProtocol/StickProtocol` into your Xcode project.
   Check "Copy items if needed", and "Create groups", and yous app's main target and other necessary targets.

3. Add the following to your Podfile and then run `pod install`:

```
use_frameworks! :linkage => :static

pre_install do |installer|
  Pod::Installer::Xcode::TargetValidator.send(:define_method, :verify_no_static_framework_transitive_dependencies) {}
  installer.pod_targets.each do |pod|
    if pod.name.eql?('YapDatabase')
      def pod.build_type;
         Pod::BuildType.static_library # >= 1.9
      end
    end
  end
end

pod 'SimpleKeychain', '1.1.0'
pod 'StickySignalProtocolC', '1.0.2'
pod 'SignalArgon2'
pod 'CryptoSwift'
pod 'SQLCipher', ">= 4.0.1", :modular_headers => true
pod 'YapDatabase/SQLCipher', :git => 'https://github.com/signalapp/YapDatabase.git', branch: 'signal-release', :modular_headers => true
pod 'Mantle', :modular_headers => true
```

4. Copy the `stick-protocol/ios/StickProtocol/DatabaseSetup` directory into your project. It opens the key
   database through `StickProtocolDatabase`, which encrypts it at rest: a random 256-bit key is kept in the Keychain
   (`afterFirstUnlockThisDeviceOnly`, not synchronisable, in your app-group access group), a database left in plain
   SQLite by a version before 1.3.0 is encrypted in place on the first open, and the database files are excluded from
   backups. Your app needs the `group.<bundle id>` app group, and the same app group as a Keychain access group.

   The library and its dependencies build for iOS 15 and later. If an app extension of yours also opens the
   database, pass `multiProcess: true` in every process so YapDatabase invalidates its caches across processes.

   `StickProtocolDatabase.openOrReset` returns `didReset: true` when the file was encrypted but its key was gone
   (a device migration or a keychain reset): the old file has been deleted and your app must send the user to login,
   which restores their keys from the server backup. Never open the database with a plain `YapDatabase(path:)` again:
   SQLCipher would refuse the encrypted file.

5. Add the following to your bridging header:

```
#import <YapDatabase/YapDatabase.h>
#import <CommonCrypto/CommonHMAC.h>
#import "CommonCryptoProvider.h"
#import "SignalAddress.h"
#import "SignalCiphertext.h"
#import "IdentityKeyPair.h"
#import "KeyPair.h"
#import "PreKey.h"
#import "PreKeyBundle.h"
#import "PreKeyMessage.h"
#import "SignalMessage.h"
#import "Serializable.h"
#import "SPSignedPreKey.h"
#import "SignalContext.h"
#import "KeyHelper.h"
#import "SessionBuilder.h"
#import "SessionCipher.h"
#import "IdentityKeyStore.h"
#import "PreKeyStore.h"
#import "SenderKeyStore.h"
#import "SessionStore.h"
#import "SignedPreKeyStore.h"
#import "SignalStorage.h"
#import "SignalError.h"
#import "SPIdentity.h"
#import "SPIdentityKey.h"
#import "SPPreKey.h"
#import "SignedPreKey.h"
#import "SPSignalSession.h"
#import "SPSenderKey.h"
#import "SenderKeyDistributionMessage.h"
#import "SenderKeyName.h"
#import "GroupCipher.h"
#import "GroupSessionBuilder.h"
#import "SenderKeyRecord.h"
#import "FileCrypto.h"
#import "argon2.h"
```

6. Open the database once at launch and hand it to `StickProtocol`:

```swift
let (database, didReset) = try DatabaseSetup.setupDatabase(bundleId: Bundle.main.bundleIdentifier!)
if didReset {
    // the key database could not be read and was recreated: route the user to login
}
let stickProtocol = StickProtocol(service: Bundle.main.bundleIdentifier!,
                                  accessGroup: "group." + Bundle.main.bundleIdentifier!,
                                  db: database)
```

From Objective-C the same call is `[StickProtocolDatabase openWithAppGroup:keychainService:error:]`.

## Calling the library

Methods that take server or peer input report failure instead of terminating the app:

- `pbDecrypt` throws `SPError` for a ciphertext that is not in the stored shape or does not decrypt. Call it with
  `try`.
- `reInitialize` returns `false` when the bundle is malformed or a key does not decrypt with the password; treat
  that as a failed login. `initPairwiseSession`, `reinitMyStickySession` and `swapIdentityKey` return `Bool`, and
  `decryptPreKeys` the number of prekeys stored. All are `@discardableResult`.
- `reEncryptKeys(bundle:currentPassword:newPassword:progressEvent:)` re-encrypts the key bundle the server returns
  for the current password. Use it for a password change, so keys created on the user's other devices are covered.

The password is kept in a synchronisable Keychain item readable while the device is unlocked (`whenUnlocked`). Read
it only from foreground flows.

## Consuming the library as a pod

`ios/StickProtocol/StickProtocolLib.podspec` builds the library from this repository at tag `ios-<version>`. The
podspec is not at the repository root, which a `:git` reference would need, so point at the file itself:

```
pod 'StickProtocolLib', :podspec => 'https://raw.githubusercontent.com/sticknet/stick-protocol/ios-1.3.3/ios/StickProtocol/StickProtocolLib.podspec'
pod 'YapDatabase/SQLCipher', :git => 'https://github.com/signalapp/YapDatabase.git', branch: 'signal-release', :modular_headers => true
```

The Swift module is `StickProtocolLib` (since 1.3.1; it was `StickProtocol` before, which collided with an
integrator's own module of that name), so write `import StickProtocolLib`. The podspec depends on
`YapDatabase/SQLCipher`; the line above makes that resolve to the signal-release fork, and the podspec passes the
`SQLITE_HAS_CODEC` define to Swift so the key database's cipher options compile. The pre-install hook from step 3
still applies.

Now your app should compile and run successfully, and you should be able to follow
the <a href="https://www.sticknet.org/stick-protocol/usage-documentation">usage documentation</a>.,

Pod::Spec.new do |spec|

  spec.name         = "StickProtocol"
  spec.version      = "1.3.6"
  spec.summary      = "End-to-End Encryption Protocol Tailored For Social Network Platforms"
  spec.swift_version = "5.0"

  spec.description  = <<-DESC
                  End-to-End Encryption (E2EE) has become a de facto standard in messengers, especially after the development of the secure messaging protocol – Signal. However, the adoption of E2EE has been limited to messengers, and has not yet seen a noticeable trace in social networks, despite the increase in users’ privacy violations. The Stick protocol is an E2EE protocol, based on the Signal protocol, specifically designed for social networks. The Stick Protocol is the first of its kind to support re-establishable encryption sessions in an asynchronous and multi-device setting while preserving forward secrecy and introducing backward secrecy.
                   DESC

  spec.homepage     = "https://github.com/sticknet/stick-protocol"
  spec.license      = { :type => "GPLv3", :text => "Copyright © 2018-2026 Sticknet"}
  spec.author       = { "Omar Basem" => "founder@sticknet.org" }

  spec.ios.deployment_target = "15.0"
  # The Swift module is `StickProtocol` (`import StickProtocol`), as the Xcode project's framework target has always
  # been named. From 1.3.1 to 1.3.3 the pod was `StickProtocolLib`, to leave the name to an integrator's own module;
  # since 1.3.4 an integrator's bridging module takes another name instead (Sticknet's is `ExpoStickProtocol`).

  # Built from the repository at the matching tag. Until 1.3.0 the podspec fetched a prebuilt framework from a
  # file-sharing link, which nothing tied to a commit of this repository.
  spec.source       = { :git => "https://github.com/sticknet/stick-protocol.git", :tag => "ios-#{spec.version}" }
  spec.source_files = "ios/StickProtocol/StickProtocol/**/*.{h,m,swift}"
  spec.public_header_files = "ios/StickProtocol/StickProtocol/**/*.h"
  spec.private_header_files = "ios/StickProtocol/StickProtocol/**/*_Internal.h"
  spec.requires_arc = true

  # The prebuilt libsignal framework has no arm64 simulator slice. Swift imports YapDatabase as a Clang module, and
  # the SQLCipher options the key database uses (cipherKeySpecBlock) exist in its headers only with this define.
  spec.pod_target_xcconfig = {
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'arm64',
    'OTHER_SWIFT_FLAGS' => '$(inherited) -Xcc -DSQLITE_HAS_CODEC',
  }
  spec.user_target_xcconfig = { 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'arm64' }

  spec.dependency 'StickySignalProtocolC', '~> 1.0.2'
  spec.dependency 'SimpleKeychain', '~> 1.1'
  spec.dependency 'CryptoSwift'
  spec.dependency 'SignalArgon2'
  spec.dependency 'SQLCipher', '>= 4.0.1'
  spec.dependency 'Mantle'
  # The dependency edge is what gives this target YapDatabase's module map. The fork it resolves to is chosen by
  # the consuming Podfile, which declares the signal-release branch from git, as the README's Podfile shows.
  spec.dependency 'YapDatabase/SQLCipher'
  # SPLogs.h logs through CocoaLumberjack; YapDatabase brings it too, but the import is this library's own.
  spec.dependency 'CocoaLumberjack'

end

#!/bin/sh
# Builds a small iPhone app with a framework and an extension. Usage: make_test_ipa.sh OUT.ipa (needs Xcode)
set -eu
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Payload/Hello.app"
kit="$app/Frameworks/Kit.framework"
part="$app/PlugIns/Part.appex"
mkdir -p "$kit" "$part"
swift() { xcrun -sdk iphoneos swiftc -target arm64-apple-ios17.4 -O "$@"; }

info() {  # file, identifier, executable, type, more
  cat > "$1" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$2</string><key>CFBundleExecutable</key><string>$3</string>
<key>CFBundleName</key><string>$3</string><key>CFBundlePackageType</key><string>$4</string>
<key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleVersion</key><string>1</string>
<key>MinimumOSVersion</key><string>17.4</string><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
$5
</dict></plist>
EOF
}

echo 'public func word() -> String { "Hello from Icestore" }' > "$work/kit.swift"
cat > "$work/app.swift" <<'EOF'
import SwiftUI
import Kit
@main struct Hello: App { var body: some Scene { WindowGroup { Text(word()) } } }
EOF
cat > "$work/part.swift" <<'EOF'
import UIKit
@objc(Share) class Share: UIViewController {}
EOF
swift -emit-library -emit-module -module-name Kit -Xlinker -install_name -Xlinker @rpath/Kit.framework/Kit \
  -emit-module-path "$work/Kit.swiftmodule" -o "$kit/Kit" "$work/kit.swift"
swift -parse-as-library -I "$work" -Xlinker -rpath -Xlinker @executable_path/Frameworks -o "$app/Hello" \
  "$work/app.swift" "$kit/Kit"
swift -parse-as-library -module-name Part -Xlinker -e -Xlinker _NSExtensionMain -framework Foundation -o "$part/Part" \
  "$work/part.swift"
info "$app/Info.plist" com.example.hello Hello APPL '<key>UILaunchScreen</key><dict/>'
info "$kit/Info.plist" com.example.hello.kit Kit FMWK ''
info "$part/Info.plist" com.example.hello.part Part XPC! '<key>NSExtension</key><dict>
<key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
<key>NSExtensionPrincipalClass</key><string>Share</string></dict>'
rm -f "$out"
cd "$work" && zip -qry "$out" Payload

#!/bin/sh
# Lets Apple's codesign check what Icestore signs. Usage: sh tests/sign/check_macos.sh (macOS with Xcode)
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sh tools/dev/make_test_ipa.sh "$work/in.ipa"
python3 -m tests.sign.sign_test_ipa "$work/in.ipa" "$work/out.ipa"
cd "$work"
unzip -q out.ipa
app=Payload/Hello.app
for code in "$app" "$app/PlugIns/Part.appex" "$app/Frameworks/Kit.framework"; do
  codesign -d --verbose=4 --entitlements - "$code" > shown.txt 2>&1
  cat shown.txt
  grep -q '^TeamIdentifier=TEAM123456$' shown.txt
  grep -q '^Page size=16384$' shown.txt
  grep -q '^Hash type=sha256' shown.txt
done
codesign -d --verbose=4 "$app" 2>&1 | grep -q '^Identifier=com.example.hello$'
# Our own certificate chain is not trusted here. Nothing else may be wrong.
if ! codesign --verify --deep --strict "$app" > verdict.txt 2>&1; then
  cat verdict.txt
  if grep -v -e CSSMERR_TP_NOT_TRUSTED -e '^In architecture' -e '^In subcomponent' verdict.txt; then exit 1; fi
fi
echo "codesign agrees"

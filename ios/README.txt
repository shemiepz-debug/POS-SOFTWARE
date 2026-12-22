POS Tracker - Native iOS App (Swift + WKWebView + XcodeGen)
Fixed Cloud Server URL: https://pos-software-production-2ea4918b.up.railway.app

GitHub Actions Build (No Mac Required):
1. Push this repository to GitHub.
2. Open the Actions tab -> Run "Build iOS IPA" or "Build All Platforms".
3. Download "POS-Tracker-iOS-IPA" artifact containing POSTracker-iOS-Unsigned.ipa.
4. Install on iPhone/iPad via AltStore, Sideloadly, TrollStore, or sign with your Apple Developer account.

Optional Automatic Signing in GitHub Secrets:
- IOS_P12_BASE64               (Base64 of your Apple Distribution .p12 certificate)
- IOS_P12_PASSWORD             (Password for the .p12 certificate)
- IOS_PROVISIONING_PROFILE_BASE64 (Base64 of your .mobileprovision file)
- IOS_TEAM_ID                  (Your 10-character Apple Team ID)
- IOS_EXPORT_METHOD            (ad-hoc, app-store, or development; default: ad-hoc)

Local Mac Build:
1. brew install xcodegen
2. cd ios && xcodegen generate
3. open POSTracker.xcodeproj

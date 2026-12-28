# Contributing to Unfilter

## Test a release

[Install the latest APK](https://github.com/Woodenbowl000/unfilter/releases/latest) and try the same connection with Unfilter off and on. If the results differ from what you expected, [open an issue](https://github.com/Woodenbowl000/unfilter/issues/new) with the following details.

- Phone model, Android version and Unfilter version
- Wi-Fi or mobile data, VPN or proxy mode, and whether Auto was enabled
- Steps to reproduce, expected result and actual result

Omit private URLs, credentials and browsing history. A public test site or a local reproduction is enough.

## Send a pull request

1. Fork the repository and follow the [build instructions](README.md#build).
2. Create a branch for one change. For a bug fix, include a regression test when possible.
3. Run `gradle testDebugUnitTest assembleDebug` from the project root.
4. Describe the change and your test results. For interface changes, include a screenshot with personal information removed.

For a first contribution, try adding a site rule matching case to `SiteRulesTest` or improving the installation instructions based on your phone.

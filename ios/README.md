# CatPhish for iPhone

Checks if a text or email looks like a scam.

- **One tap**: take a screenshot, open CatPhish, tap Check this screenshot. The app asks for your photos first. "Check my last screenshot" in the Shortcuts app does the same, also from the Action button.
- **Check a screenshot**: your phone reads the picture and sends only the words.
- **Paste a message**: copy it, tap Paste, tap Check it.
- **Share menu**: tap Share on a picture, text or link in any app, then CatPhish.

The app gives the same answers as [catphishai.com](https://catphishai.com). It needs iOS 17 or newer. It isn't in the App Store.

## Build it

On a Mac with Xcode 26:

```sh
brew install xcodegen
cd ios && xcodegen generate && open CatPhish.xcodeproj
```

To use a CatPhish server on your own Mac, start one with `tools/server.sh 8791 200` and add the launch argument `-server-port 8791`. This works in debug builds only.

No Mac? The [iPhone app workflow](../.github/workflows/ios.yml) builds the app, runs the tests and records a video of it.

The fonts are Gabarito and Figtree, under the [SIL Open Font License](Shared/Fonts).

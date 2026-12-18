# MIME Sniffing Explorer

Open [site/index.html](site/index.html) directly in a browser. No server or dependencies. Drop a file, choose an example, or edit the hex or UTF-8 input. A file supplies up to 1,445 bytes and clears the Content-Type field. The page never renders or uploads the input. Copy link includes all input bytes in the fragment, even if you have limited the number of bytes read.

Try moving the byte limit from 14 to 13 on the WebP example. Select a failed signature to compare the input, mask and expected bytes. Each column shows an independent comparison, even after the first mismatch. MP4 and WebM require further checks after their initial signatures.

The model implements [MIME Sniffing](https://mimesniff.spec.whatwg.org/) sections 4.4, 4.5, 5–7 and selected contexts from section 8. It assumes one HTTP header, support for all supplied image and media types and a complete read up to the chosen limit. The no-sniff checkbox sets the algorithm flag in browsing context. It does not model Fetch blocking. The style and script context sections are incomplete in the standard and omitted here. WebM interprets the DocType length as the size of the padded string. Untagged MP3 is omitted because the frame size bound in section 6.2.3 is inconsistent. The result cannot establish file validity, safety or actual browser behavior.

## Layout

- `site/` holds the published files. `sf.jsonc` tells Spacefast to publish only this folder, with no build or install step.
- `tests/` holds the unit tests.

## Tests

Run `node --test` from the repository root with a recent Node.js release. Tests use only built-in modules. GitHub Actions runs them on every push to `main` and every pull request.

The MIME parser was also checked against the 955 inputs in the [web-platform-tests MIME type fixtures](https://github.com/web-platform-tests/wpt/tree/master/mimesniff/mime-types/resources) from a local checkout.

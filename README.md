# PhishLens

PhishLens is an offline screening aid for suspicious email or message text. It checks common pressure and credential/payment phrases, inspects link host names and protocols, and flags raw IP addresses, shorteners, encoded internationalized labels, URL user information, unusual ports, and deep subdomains. In HTML mode it also compares a visible link label with the link destination.

The website is static: its inspection code runs in your browser. It does not submit message text to a server, open links, make DNS lookups, or query reputation services. It does not use Gmail, cookies, or analytics. A warning is not proof of fraud, and a clean report does not prove a message is safe. Avoid pasting passwords, verification codes, or other private data into any online tool.

The current scanner checks message wording, URLs, and HTML link-label mismatches. It does not authenticate senders or inspect SPF, DKIM, or DMARC. Gmail scanning is a roadmap item only; see [Privacy & Cookies](privacy.html).

## Try the website locally

Python 3.10+ is recommended, with no third-party packages required. From this folder run:

```powershell
python .\web_app.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765). Use **Load sample** and **Inspect message** for a guided demo, or select **HTML source** to check an embedded link. Press `Ctrl+C` in the terminal to stop the local page server.

You can also open `index.html` directly in a modern browser; the client-side inspection works without the Python server.

## Public website

The public site is hosted through GitHub Pages at [https://safraaztsayed-art.github.io/phish-lens/](https://safraaztsayed-art.github.io/phish-lens/). The inspection code runs in the visitor's browser.

## Command-line version

```powershell
python .\phish_lens.py .\sample_message.txt
```

For HTML content, save it as `.html` and pass that filename instead. The command-line scanner reads the file locally and prints a short report.

## Copyright and license

Copyright (c) 2026 PhishLens contributors. This project is available under the MIT License; see [LICENSE](LICENSE).

# PhishLens

PhishLens is an offline screening aid for suspicious email or message text. It checks common pressure and credential/payment phrases, inspects link host names and protocols, and flags raw IP addresses, shorteners, encoded internationalized labels, URL user information, unusual ports, and deep subdomains. In HTML mode it also compares a visible link label with the link destination.

The website is static: its inspection code runs in your browser. It does not submit message text to a server, open links, make DNS lookups, or query reputation services. A warning is not proof of fraud, and a clean report does not prove a message is safe. Avoid pasting passwords, verification codes, or other private data into any online tool.

## Try the website locally

Python 3.10+ is recommended, with no third-party packages required. From this folder run:

```powershell
python .\web_app.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765). Use **Load sample** and **Inspect message** for a guided demo, or select **HTML source** to check an embedded link. Press `Ctrl+C` in the terminal to stop the local page server.

You can also open `index.html` directly in a modern browser; the client-side inspection works without the Python server.

## Public website

This project can be hosted as a static GitHub Pages site. Enable Pages for the repository using the `main` branch and `/ (root)` as the publishing source. Once GitHub finishes deploying, the shareable page is `https://<your-github-name>.github.io/phish-lens/`.

## Command-line version

```powershell
python .\phish_lens.py .\sample_message.txt
```

For HTML content, save it as `.html` and pass that filename instead. The command-line scanner reads the file locally and prints a short report.

## Copyright and license

Copyright (c) 2026 PhishLens contributors. This project is available under the MIT License; see [LICENSE](LICENSE).

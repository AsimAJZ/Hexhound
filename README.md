# HexHound

HexHound is a static risk analyzer that helps an operator assess the potential risk of interacting with a scanned file. Structural validity is evidence, not a safety verdict: a valid file is not automatically harmless, and a malformed file is not automatically malicious. HexHound inspects bytes statically—without executing code, opening embedded URLs, or making network requests—and never declares that a file is malware.

See [GLOSSARY.md](GLOSSARY.md) for the domain vocabulary used across the CLI, JSON schema, and desktop interface.

## In-Scope Methods

Each scanned file passes through a prefix-only **hint layer** (extension and magic-byte hypotheses) followed by **format analyzers** for any hypothesized format:

* **PNG** — chunk structure, Adam7 interlace dimensions, and metadata URLs
* **JPEG** — marker stream framing, SOF/SOS consistency, and metadata URLs
* **ZIP** — EOCD/central-directory/local-header consistency, OOXML, and JAR subtypes
* **PDF** — header/trailer/xref framing, encryption flags, and active-content keywords
* **PE** — DOS/COFF/Optional headers, section permissions, Shannon entropy, and overlays
* **OLE2 / CFB** — header, FAT/directory chains, and Office macro/embedded-object Indicators
* **7-Zip** — SignatureHeader CRCs, NextHeader metadata, compression-ratio caps, and entry triage
* **ELF** — ELF32/ELF64 headers, segment/section permissions (including RWX), entropy, and overlays

## Project Layout

```text
HexHound/
├── cmd/hexhound/       # CLI entry point and CLI tests
├── internal/
│   ├── engine/         # Directory tree walker and format-analyzer dispatcher
│   ├── format/         # Format analyzers (elf, jpeg, ole2, pdf, pe, png, sevenzip, zip)
│   ├── hint/           # Extension and prefix magic-byte hypothesis layer
│   ├── report/         # Text, JSON (schema v1.0), and NDJSON progress renderers
│   └── scan/           # Core types, JSON marshaling, and Risk rating aggregation
├── frontend/           # Wails v3 desktop UI (HTML, CSS, TypeScript)
├── build/              # Platform packaging assets
├── main.go             # Wails v3 desktop entry point
└── scanservice.go      # Go service binding internal/engine to the desktop UI
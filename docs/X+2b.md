# STAGE X+2b — PDF report renderer

The second `ReportRenderer` behind the X+2a seam: a hand-written PDF built from the canonical
`DiagnosisReport`, and a "Reporte en PDF" title-bar action that saves it. Pure JDK, no library, no
reflection (native-image clean), no JavaFX inside the `report` package. The model is the single source
of truth: wording comes from its `*Text`/`*State` fields verbatim; nothing is re-derived and no UI node
is read.

## (a) Files

- **`report/PdfReportRenderer.java`** — `Rendered render(DiagnosisReport)`. Emits a PDF 1.4 document
  (`%PDF-1.4`, binary marker comment, numbered objects, page tree, xref table, trailer, `%%EOF`).
  `Rendered` carries `filename = nexus-diagnosis-report-yyyyMMdd-HHmmss.pdf` (from `meta.at()`, local
  zone) and `contentType = application/pdf`. Public no-arg constructor compresses; the package-private
  `PdfReportRenderer(boolean compress)` disables Flate so tests can read the raw Spanish strings.
  `public static String suggestedName(long)` gives the same filename to the FileChooser without
  rendering the whole document twice.
- **`ui/MainController.java`** — `exportReport(Button)` next to the title bar (`~:210`). The FileChooser
  runs on the FX thread; `buildReport()` + render + `Files.write` run on the existing probe `pool`; the
  button is disabled while generating and re-enabled on the FX thread in a `finally` (success or
  failure). Info-logs path and byte size on success, warns on failure. No new status labels.
- **`ui/Fluent.java`** — one added glyph constant `I_SAVE` (Segoe MDL2 `U+E74E`, "Save") for the button;
  no other icon fit an export action.
- **`report/PdfReportTest.java`** — headless tests (no JavaFX toolkit).
- **`report/ReportFixtures.java`** — the synthetic input builder extracted from `ReportTest` and shared
  by both test classes (`fullInput()`, `emptyTraceInput()`), so nothing is duplicated and no test builds
  `MainController`.

## (b) The PDF subset that was implemented

Deliberately the smallest 1.4 subset that renders correct, selectable, accented text with automatic
pagination — nothing speculative.

- **Objects**: `1` Catalog → `2` Pages → fonts `3/4/5` → then two objects per page (Page dict + its
  Contents stream). `/Count` and `/Kids` are computed after layout. Total objects `5 + 2·pages`.
- **Fonts**: the base-14 standard fonts, no embedding — `Helvetica` (F1), `Helvetica-Bold` (F2), and
  `Courier` (F3) for the monospace log excerpt. All three declared `/Encoding /WinAnsiEncoding`. Adding
  Courier is a small extension of the briefed "Helvetica + Helvetica-Bold" and stays inside base-14
  (still no binaries, still native-image clean); it buys column-aligned log lines.
- **Text encoding**: every string is mapped char→WinAnsi byte (CP1252). ASCII passes through; `0xA0–0xFF`
  equals Latin-1; the `0x80–0x9F` specials (`—`, `…`, curly quotes, `€`, `™`, …) go through a small
  switch. `(`, `)`, `\` are escaped in literals; control chars become spaces; genuinely unmappable
  chars become `?`. A short **transliteration** pass runs first for meaningful symbols the base-14 fonts
  cannot draw: `→`→`->`, `←`→`<-`, `↑`→`^`, `↓`→`v`, `≥`→`>=`, `≤`→`<=`. In practice the only
  non-WinAnsi glyph present in model wording is `≥` (in the CGNAT criterion text), so this keeps
  `≥2 capas de NAT privadas (b)` readable instead of `?2 …`.
- **Content streams**: built as operator text with one `BT … Tm (…) Tj ET` per line (absolute text
  matrix per line — page breaks need no cursor bookkeeping). Compressed per page with
  `java.util.zip.Deflater` (zlib, exactly what `/FlateDecode` expects); with compression off the stream
  is the raw bytes and `/Filter` is omitted.
- **Assembly / offsets**: the whole file is assembled as a `StringBuilder` of chars `0–255` and encoded
  once with ISO-8859-1, so a char is a byte and xref offsets are just `length()` positions. Stream bytes
  (raw or deflated) are folded in as `(char)(b & 0xFF)`. xref entries are the exact 20-byte form; the
  trailer is `<< /Size N /Root 1 0 R >>` + `startxref` + `%%EOF`.
- **Layout engine** (`Doc`): A4 portrait (`595.28 × 841.89`), 46 pt margins, top-down flow. Primitives:
  `heading1`/`heading2` (with a rule), `field` (bold muted label + hanging-indented, color-coded value),
  `para` (width-aware word wrap; a word wider than the column is hard-split by character), `bullet`,
  `stamp` ("medido: …"), `table`, `rule`, and a centered `footer`. Line wrapping uses a built-in
  Helvetica advance-width table (units/1000 by WinAnsi byte; Courier is fixed 600), so wraps are faithful
  without any external metrics. Tables wrap each cell independently, size the row to the tallest cell,
  break the page when a row would cross the footer, and **repeat the header** on the new page. Footers
  ("página N de M") are appended after layout, once the page total is known.
- **Verdict color**: `*State` values `GOOD/BAD/AMBER/NEUTRAL` tint the value text green/red/amber/gray;
  domain-enum states stay ink. Color only reinforces — the verdict is always in the words, never encoded
  as color alone.

### Limitations (intentional)

- No embedded fonts, no Unicode/CID — only what WinAnsi covers (Latin-1 + CP1252 specials); the rest is
  transliterated or `?`. Fine for a Spanish report; a future non-Latin need would require an embedded
  font, out of scope here.
- No images, no vector charts. The ping series and Wi-Fi histogram are reported as numbers/tables, not
  drawn (a sparkline via path ops was considered and left out as speculative).
- The advance-width table is Helvetica's, reused for Helvetica-Bold; bold headings are short and never
  wrap, so the tiny under-estimate is harmless.
- Wrapping is `O(n²)` per line (re-measures on each word); irrelevant at report sizes.
- The log excerpt is capped at the **last `LOG_MAX_LINES` (120)** lines with a note; the model already
  bounds the log to 64 KB, and a full dump could be a dozen+ pages. Flagged below.

## (c) Absent vs empty — mirrored from the JSON renderer

Same semantics as `JsonReportRenderer`, adapted to a document:

- **Absent** (`null` section reference) → the section is **omitted entirely**: no heading, no note. The
  "Ruta y enlace" umbrella heading itself is skipped when all six path-quality leaves are absent.
- **Empty but measured** (section present, its list `[]`) → the heading and its `medido:` timestamp
  render, and the table prints the explicit note `Medido sin resultados` (e.g. a traceroute that answered
  zero hops). Absent and empty never collapse into the same output.

## (d) How model sections map to pages

Top-down in model order, grouped exactly as X+2a prescribed; pages break automatically wherever the flow
overflows, so the mapping is by order, not by fixed page:

| Model | PDF block |
|---|---|
| `meta` | Document header (app name, "Reporte de diagnóstico de red", host/OS/arch/Java, generation time) |
| `identity` | **Identidad** — key/values + CGNAT criteria as a bulleted list |
| `localConfig` | **Configuración local** — key/values + `Adaptadores` table + `Rutas` table |
| `ping` `trace` `bufferbloat` `bandwidth` `pmtu` `dualStack` | **Ruta y enlace** (one heading) — one sub-block each, in model order; `trace.hops` and `dualStack.races` are tables |
| `hardware` | **Hardware** — NIC key/values + Wi-Fi key/values + visible-APs table |
| `dns` | **Salud de DNS** — worst-case aggregates + per-resolver table |
| `interference` | **Interferencia** — headline + TLS (+ chains table) + roots (+ suspicious table) + proxy (+ table) + services table + ETW/deep |
| `topology` | **Dispositivos en la red local** — one devices table per subnet (with the v6/v6Local column) |
| `log` | **Registro** — Courier excerpt of the active log tail, stated as an excerpt |

The trace table drops its **Host** column when no hop carries a PTR name and shows it when any hop does.

## (e) Contract points resolved / flagged

- **"Bufferbloat grade text"**: the model retains `grade` (`A`, `B+`, …) and `gradeState`, not the Spanish
  word ("excelente"…), which lives only in the UI pill. Per the "reuse the model verbatim, never
  re-derive wording" rule, the PDF prints the grade letter under a `Nota Waveform` label plus the numeric
  baseline/bloat/p95, and colors it by `gradeState`. It does **not** import `PathPills` to reconstruct the
  word. If the Orchestrator wants that word in the report, the clean fix is to add a `gradeText` to the
  model in the collector (one line), not to re-map it here.
- **DNS wording**: likewise, the resolver pill sentences ("compatible"/"rechazado") are UI-only; the model
  carries the probe result (`SUPPORTED`/`REFUSED`/…) and the pill `*State`. The table shows those, colored
  by state. No re-derivation.
- **Courier as a third font** — extension of the briefed two fonts, justified above; flag if strict
  two-font output is required (the log would then render in Helvetica, losing column alignment).
- **Log line cap (120)** — a second bound on top of the model's 64 KB, to keep the PDF small. Flag if the
  full 64 KB tail must appear.
- **Ping series / Wi-Fi occupancy not drawn** — reported as numbers/tables. Flag if a visual is wanted;
  it would be a path-op sparkline, straightforward but currently speculative.
- **Initial filename source** — the FileChooser seeds its name from `PdfReportRenderer.suggestedName(now)`
  so the dialog opens instantly; the actual bytes are rendered off-thread afterwards and written to the
  path the user chose (the `Rendered.filename()` suggestion is not forced onto the user's selection).

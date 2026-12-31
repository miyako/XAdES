# XAdES — technical specification

This document is the design contract for the `XAdES` 4D component and its bundled
`xades` CLI. It describes the implemented surface and its limits; it is not a
roadmap. Where the implementation is narrower than the XAdES standard, the
narrower behaviour is stated explicitly.

## 1. Purpose

Sign and verify XML documents with enveloped XAdES Baseline signatures from 4D
code, without requiring a host-installed plug-in or a 4D plug-in SDK.

The component is a **CLI-backed 4D component**: host code calls component
classes, which launch the bundled native executable as a separate process over
`4D.SystemWorker`. The executable is shipped in the component at
`Resources/bin/macOS/xades` (universal) and `Resources/bin/Windows/xades.exe`.

## 2. Identity and layout

| Item | Value |
| --- | --- |
| Repository / component / release | `XAdES` (case-sensitive) |
| 4D namespace | `XAdES` — host code uses `cs.XAdES.Signer`, `cs.XAdES.Toolkit` |
| CLI basename | `xades` (no path, no extension) |
| Language | Go, single implementation, vendored dependencies |
| Protocol | 1 |

Internal class references inside the component use `cs.Signer`, `cs.Toolkit`
and `cs._Tool`; the host namespace is applied by 4D when the component is loaded.
Underscore-prefixed classes are internal by convention only and are not part of
the supported host API.

## 3. Layers

| Layer | Classes | Responsibility |
| --- | --- | --- |
| High level | `Signer` | Plain-language answers for sign, verify, add timestamp |
| Low level | `Toolkit` | One method per CLI command; returns decoded protocol values |
| Internal | `_Tool`, `_CLI`, `_Process`, `Method/_CaptureError` | Argument encoding, process launch, protocol decoding |

`Signer` never launches a process itself: it builds options and calls `Toolkit`.
`Toolkit` extends `_Tool`, which owns the single protocol decoder. `_CLI` resolves
the executable under the component's own `RESOURCES/bin` and rejects any
supplied path. `_Process` is the only class that creates a `4D.SystemWorker`.

The adapter is generic and the feature logic lives in the CLI. Feature-specific
validation (XML well-formedness, certificate parsing, signature coverage) is not
duplicated in the 4D layer.

### Argument and process rules

* `4D.SystemWorker.new` receives one quoted command-line Text, never an argv
  collection and never a shell (`cmd /c`, `bash -c` and `eval` are not used).
* Arguments must be Text, `4D.File` or `4D.Folder`. Numeric, Boolean, Null,
  date, time, Collection and plain Object values are rejected before any
  object-instance check.
* Embedded NUL is rejected with `Position(Char(0); $argument; *)>0`.
* Worker options: `dataType:"text"`, `encoding:"UTF-8"`, `hideWindow:true`,
  `timeout:30`, `currentDirectory:file.parent`. Stdin is closed after the
  optional password is written.
* The exit status is observed again for a bounded interval after `wait()`, so a
  process that exits immediately after writing its envelope is not reported as
  `process_terminated`. A terminated or timed-out process keeps a Null status
  and fails.
* A nonempty stderr is not itself a failure. Missing status, launch failure,
  timeout, system error, nonzero status and malformed protocol are failures.

## 4. Host API

### `cs.XAdES.Signer`

The high-level surface translates common operations and returns an object with
`success` and, on success, a `message`; `verify` additionally returns `valid` and
`status`.

| Method | Behaviour |
| --- | --- |
| `sign($document; $certificate; $password; $output)` | Signs with a PKCS#12 identity. Default output is `<name>.signed.xml` beside the input. Uses B-T when a timestamp server was supplied to the constructor, otherwise B-B. |
| `verify($document; $trusted)` | Verifies with the supplied PEM anchors. Without anchors the verdict is `unverified`, never `valid`. |
| `addTimestamp($document; $output)` | Adds an archival timestamp using the constructor's server. Fails if none is configured. |

The constructor takes an optional RFC 3161 URL. The signer identity is not
retained by the component; the password is passed to the CLI on stdin.

### `cs.XAdES.Toolkit`

| Method | CLI command | Options |
| --- | --- | --- |
| `version()` | `--version` | — |
| `sign($in; $out; $p12; $password; $options)` | `sign` | level, tsa, signingTime |
| `verify($in; $options)` | `verify` | roots, tsaRoots |
| `extend($in; $out; $tsa)` | `extend` | — |
| `prepare($in; $out; $cert; $options)` | `prepare` | signingTime |
| `finalize($in; $out; $signature)` | `finalize` | — |

Results have the shape `{ok:true; value}` or `{ok:false; error:{code,message}}`.
`value` is the decoded protocol 1 response, including `protocol`.

## 5. CLI protocol 1

Every successful invocation writes one compact JSON object plus LF to stdout
and exits 0. Every failure writes one compact JSON error object plus LF to
stderr and exits 1 for an operation failure or 2 for an argument failure:

```json
{"protocol":1,"error":{"code":"invalid_arguments","message":"--out is required"}}
```

The `protocol` field must be a numeric `1`. A JSON scalar, Boolean or Null
`protocol` is rejected by the decoder.

| Command | Required | Optional |
| --- | --- | --- |
| `sign` | `--in`, `--out`, `--p12` | `--password-stdin`, `--level B-B\|B-T`, `--tsa URL`, `--signing-time RFC3339` |
| `verify` | `--in` | `--roots pem`, `--tsa-roots pem`, `--out` (not written) |
| `extend` | `--in`, `--out`, `--tsa URL` | — |
| `prepare` | `--in`, `--out`, `--cert pem` | `--signing-time RFC3339` |
| `finalize` | `--in`, `--out`, `--signature base64` | — |

`--level` defaults to `B-B`. `B-T` and `extend` require `--tsa`. Unknown,
missing and stray arguments are rejected with the offending field named in the
diagnostic. The PKCS#12 password is never an argument; it is read from stdin
when `--password-stdin` is present.

Success responses:

| Command | Fields |
| --- | --- |
| `sign` | `level`, `output`, `signer` |
| `verify` | `verdict`, `signatures[]` |
| `extend` | `level` (`B-T`), `output` |
| `prepare` | `digest`, `digestAlgorithm`, `signatureMethod`, `output` |
| `finalize` | `level` (`B-B`), `output` |
| `--version` | `version` |

Each `verify` signature entry reports `verdict`, `coversDocument`, `indication`,
`subIndication`, and, when available, `level`, `signer` and `signingTime`.

## 6. Verification model

The verdict has three states:

* `valid` — the signature is cryptographically intact, covers the document and
  the signing certificate chains to the supplied trust anchors.
* `unverified` — the check ran but could not establish trust (for example no
  anchors were supplied, or a chain is incomplete).
* `invalid` — the document was changed after signing, the signature is
  malformed, or the signature does not cover the whole document.

An invalid signature is a **successful verification** (exit 0 with
`verdict:"invalid"`). This keeps "the check could not run" and "the document is
bad" separate.

Coverage rule: a signature is acceptable only if it has a `URI=""` reference
whose transforms are confined to enveloped-signature and XML canonicalization.
This rejects signature-wrapping attacks, and also rejects detached or partial
signatures produced by other tools.

Trust is caller-supplied only. Without `--roots` nothing can be `valid`; the
operating system trust store is not consulted. Timestamp anchors are supplied
independently through `--tsa-roots`.

`signingTime` is the signer's claimed time. It is reported, not trusted as
independent evidence unless a valid timestamp is also present.

## 7. External key flow (smart card / HSM / remote signing)

`prepare` builds and writes the signature with a zero placeholder
`SignatureValue` and returns the digest of the canonicalized `SignedInfo`,
together with the digest algorithm and signature method (`RSA-SHA256` for RSA;
SHA-256/384/512 ECDSA according to the curve).

The device signs that digest and `finalize` writes the supplied signature into
the prepared document, verifies it against the prepared structure and refuses
to save a mismatch.

Encoding required from the device:

* RSA: PKCS#1 v1.5 signature over the SHA-256 digest. A PKCS#11 device using
  `CKM_RSA_PKCS` must prepend the DigestInfo structure itself.
* ECDSA: raw `r||s`, not DER.

The two calls need no state between them: `SignatureValue` is not covered by
`SignedInfo`, so the prepared document carries everything `finalize` needs.

## 8. Security and safety invariants

* Existing output files are never overwritten (`output_exists`).
* A document that already contains a signature is not re-signed
  (`already_signed`), because a second enveloped signature over `URI=""` would
  silently break the first.
* XML DTDs are rejected by the parser.
* The CLI reads the PKCS#12 password only from stdin; the 4D layer never puts a
  password in argv.
* Certificate validity is checked at signing time (`certificate_expired`).
* Trust anchors are explicit; no implicit OS or network trust.
* All file paths come from the caller; the CLI does not use a shell.

## 9. Supported profiles and limits

* Enveloped XML signatures only: no detached, enveloping, counter-signature or
  ASiC containers.
* Baseline levels B-B and B-T only. B-LT and B-LTA are not implemented.
* No revocation checking (CRL/OCSP), no archive timestamp validation and no
  long-term validation data collection.
* No EU trusted list, no qualified-status (eIDAS) claim, no national profiles
  and no XAdES-EPES signature policy.
* Timestamps require an RFC 3161 HTTP endpoint available to the process.
* The process call is synchronous with a finite 30-second timeout. There is no
  background worker, callback or persistent session.

## 10. Dependencies and licensing

The CLI uses `github.com/greatliontech/xmldsig` (v0.1.x) for XMLDSig/XAdES
baseline processing, `go-pkcs12` for PKCS#12 decoding, and the vendored
transitives (`etree`, `pkcs7`, `timestamp`, `x/crypto`). Dependencies are pinned
in `cli/go.mod`, `cli/go.sum` and `cli/vendor/`, and the CLI builds offline with
`-mod=vendor`.

The upstream `xmldsig` module is vendored in `cli/third_party/xmldsig` with a
small patch for external-key signing (`cli/third_party/xmldsig/PATCH.md`).
Required notices are shipped under `component/XAdES/Resources/licenses/`,
including the Go runtime notice. This is a notice-presence check, not a legal
audit.

## 11. Testing and acceptance

* Go tests cover sign/verify, tamper detection, no-overwrite, no-re-sign and the
  prepare/finalize external-key round trip.
* Python CLI tests build the vendored CLI and exercise the same contract,
  including malformed input and argument diagnostics.
* Native CLI contract vectors (`tests/cli-contract.json`) contain feature
  success, tampered/untrusted verdicts and argument failures.
* The 4D host fixture (`tests/host/`) runs the real namespaced classes through
  `cs.XAdES.Toolkit` with real fixture files, checks the three verdicts and
  checks process-level failure modes (missing executable, unsupported target,
  launch failure, rejected argument types, NUL, File/Folder arguments).
* Release acceptance requires native macOS and Windows CLI builds, a universal
  macOS resource, fresh 4D compilation, package integrity and loading the
  unpacked compiled component from the final ZIP. A local Apple Silicon result
  is not a cross-platform acceptance of Intel/Windows 4D.
* XAdES conformance has not been validated against the EU DSS validator; that
  remains a pre-production check.

## 12. Versioning and release

Component versions and release tags are prefix-free SemVer (`0.1.0`). The CLI's
`const version` is a registered version surface, so Bump version keeps it
aligned with the component version.

`release-policy.json` independently selects exact component versions for Apple
Developer ID signing/notarization and central Windows Authenticode signing.
Unsigned local package acceptance remains valid without either credential
set. Apple signing consumes the repository's user-owned secret names only; the
Windows publisher is enrolled in `miyako/4d-windows-signing` through the
repository's canary and release caller.

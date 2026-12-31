# cs.XAdES.Toolkit

Low-level, one-to-one binding of the `xades` CLI (protocol 1). Methods return
`{ok:true; value}` with the decoded CLI response, or `{ok:false; error:{code,
message}}`. Errors reported by the CLI keep their own code and message.

## Constructor

`cs.XAdES.Toolkit.new([$target : Text])`

Pass `""` (or omit the target) to select the native target: `macOS-universal`
or `Windows-x64`. A different value makes the class return
`unsupported_architecture`.

## Methods

| Method | CLI command |
| --- | --- |
| `version()` | `--version` |
| `sign($in; $out; $p12; $password; $options)` | `sign` |
| `verify($in; $options)` | `verify` |
| `extend($in; $out; $tsa)` | `extend` |
| `prepare($in; $out; $cert; $options)` | `prepare` |
| `finalize($in; $out; $signature)` | `finalize` |

Input and output parameters accept `4D.File` values. Options are an Object:

* `sign`: `level` (`"B-B"` or `"B-T"`), `tsa` (URL), `signingTime` (RFC 3339).
* `verify`: `roots` (PEM file with certification authorities), `tsaRoots`
  (PEM file with timestamp authorities).
* `prepare`: `signingTime` (RFC 3339).

The PKCS#12 password is passed to the CLI on stdin, never as an argument.

## External key flow

`prepare` returns `value.digest` (base64), `value.digestAlgorithm` and
`value.signatureMethod`; the device signs the digest and `finalize` receives
the base64 signature. RSA signatures are PKCS#1 v1.5 with the DigestInfo
prepended; ECDSA signatures are raw `r||s`.

See [DESIGN.md](../../../DESIGN.md) for the full protocol and verification model.

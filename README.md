# XAdES — XAdES signing and verification for 4D

## Approved 4D component migration

- The root `Info.plist` is authoritative at `21.0.0`; its `CFBundleShortVersionString` and `CFBundleVersion` must match `template.json` and `package.json`.
- Release archives use `<name>.4dbase/Contents/`, including `Contents/Info.plist`, `Contents/Resources/`, `Contents/Libraries/`, and `Contents/<name>.4DZ`. Source component folders retain their original project layout.
- **Build** is the only release dispatch. Its `mode` input defaults to `patch`; the integrated bump job reads the plist, commits and pushes synchronized source, and preflight/build/publication use the resulting SHA and prefix-free tag. `bump-version.yml` is retired. Earlier text describing a separate Bump workflow or an old package layout is superseded by this contract.


A 4D component that signs and verifies XML documents with enveloped XAdES
Baseline signatures. It wraps a bundled native Go CLI in `Resources/bin/`.
Namespace `XAdES`, CLI `xades`, component and release name `XAdES`.

The current release is [21.0.0](https://github.com/miyako/XAdES/releases/tag/21.0.0).
The full design contract is [DESIGN.md](DESIGN.md).

## Install

In the host's Dependency manager, add the **GitHub** dependency
`miyako/XAdES` and select the released tag. The release asset is `XAdES.zip`.

Alternatively declare it in the host's `Project/Sources/dependencies.json`:

```json
{
  "version": 2100,
  "dependencies": {
    "XAdES": {"github": "miyako/XAdES", "tag": "21.0.2"}
  }
}
```

For a manual installation, unzip `XAdES.zip` and copy `XAdES.4dbase` into the
host's `Components/` folder.

The component is a CLI-backed 4D component, not a native 4D plug-in. Its
executable ships inside the component:

```text
XAdES.4dbase/
  Project/XAdES.4DProject
  Project/Sources/Classes/
    Signer.4dm              high-level API
    Toolkit.4dm             one method per CLI command
    _Tool.4dm               protocol decoding
    _CLI.4dm                bundled executable resolution
    _Process.4dm            argument quoting and process execution
  Documentation/Classes/    class reference
  Resources/bin/macOS/xades       universal executable
  Resources/bin/Windows/xades.exe x64 executable
  Resources/licenses/             bundled dependency notices
```

## Use

### High-level `Signer`

```4d
var $signer : cs.XAdES.Signer
var $answer : Object

$signer:=cs.XAdES.Signer.new()  // or .new("https://your-tsa.example")
$answer:=$signer.sign(File("/DATA/invoice.xml"); File("/DATA/me.p12"); $password)
If ($answer.success)
  $answer:=$signer.verify($answer.file; File("/DATA/trusted.pem"))
  ALERT($answer.message)  // check $answer.valid, not $answer.success
End if
```

| Method | Behaviour |
| --- | --- |
| `sign($document; $certificate; $password; $output)` | Signs with a PKCS#12 identity. When `$output` is omitted, writes a `.signed.xml` file beside the input. Uses B-T when the constructor received a timestamp server, otherwise B-B. |
| `verify($document; $trusted)` | Verifies against the supplied PEM anchors. Without anchors the verdict is `unverified`, never `valid`. |
| `addTimestamp($document; $output)` | Adds a signature timestamp using the timestamp server supplied to the constructor. Fails if none was configured. |

`verify` returns `{success, valid, status, signatures, message}`. A
`success:true` answer with `valid:false` means verification ran but the document
was not both intact and trusted. `status` is `valid`, `unverified` or `invalid`;
`addTimestamp` returns `{success, file, message}` on success.
The constructor takes an optional RFC 3161 timestamp URL.

### Low-level `Toolkit`

```4d
var $tool : cs.XAdES.Toolkit
var $result : Object

$tool:=cs.XAdES.Toolkit.new("")
$result:=$tool.version()
If ($result.ok)
  ALERT($result.value.version)
Else
  ALERT($result.error.code+": "+$result.error.message)
End if
```

| Method | CLI command | Options |
| --- | --- | --- |
| `version()` | `--version` | — |
| `sign($in; $out; $p12; $password; $options)` | `sign` | `level`, `tsa`, `signingTime` |
| `verify($in; $options)` | `verify` | `roots`, `tsaRoots` |
| `extend($in; $out; $tsa)` | `extend` | — |
| `prepare($in; $out; $cert; $options)` | `prepare` | `signingTime` |
| `finalize($in; $out; $signature)` | `finalize` | — |

Results have the shape `{ok:true, value}` or `{ok:false, error:{code, message}}`.
`value` is the decoded protocol 1 response. Inputs and outputs are `4D.File`
values; the certificate passed to `prepare` is a PEM file. Pass `""` (or omit
the argument) to `Toolkit.new` to select the native target.

### Smart card, HSM and remote signing

`prepare` creates a signature with a zero placeholder `SignatureValue` and
returns the digest that an external device must sign. `finalize` inserts the
returned signature and verifies it against the prepared structure.

```4d
var $tool : cs.XAdES.Toolkit
var $prepared; $result : Object
var $signature : Text

$tool:=cs.XAdES.Toolkit.new("")
$prepared:=$tool.prepare(File("/DATA/invoice.xml"); \
  File("/DATA/prepared.xml"); File("/DATA/signer.pem"); Null)
If ($prepared.ok)
  $signature:=MyDeviceSign($prepared.value.digest)  // returns base64
  $result:=$tool.finalize(File("/DATA/prepared.xml"); \
    File("/DATA/signed.xml"); $signature)
End if
```

The device signs a digest:

* RSA: PKCS#1 v1.5 over the digest. A PKCS#11 device using `CKM_RSA_PKCS` must
  prepend the DigestInfo structure itself.
* ECDSA: return raw `r||s`, not DER.

## CLI contract

The `xades` executable prints one compact JSON line plus LF on stdout and exits
0 on success. Failures print one compact JSON error line plus LF on stderr and
exit 1 for an operation failure or 2 for an argument failure.

| Command | Required | Optional |
| --- | --- | --- |
| `sign` | `--in`, `--out`, `--p12` | `--password-stdin`, `--level B-B\|B-T`, `--tsa URL`, `--signing-time RFC3339` |
| `verify` | `--in` | `--roots pem`, `--tsa-roots pem` |
| `extend` | `--in`, `--out`, `--tsa URL` | — |
| `prepare` | `--in`, `--out`, `--cert pem` | `--signing-time RFC3339` |
| `finalize` | `--in`, `--out`, `--signature base64` | — |
| `--version` | — | — |

```sh
xades --version
xades sign --in invoice.xml --out signed.xml --p12 me.p12 --password-stdin
xades verify --in signed.xml --roots trusted.pem
```

The PKCS#12 password is read only from stdin with `--password-stdin`; it is
never accepted as a command-line argument.

Success responses:

| Command | Fields |
| --- | --- |
| `sign` | `level`, `output`, `signer` |
| `verify` | `verdict`, `signatures[]` |
| `extend` | `level`, `output` |
| `prepare` | `digest`, `digestAlgorithm`, `signatureMethod`, `output` |
| `finalize` | `level`, `output` |
| `--version` | `version` |

| Command | Result |
| --- | --- |
| `xades --version` | `{"protocol":1,"version":"21.0.2"}` |

Each `verify` signature entry includes `verdict`, `coversDocument`,
`indication` and `subIndication`, with `level`, `signer` and `signingTime` when
available.

On failure:

```json
{"protocol":1,"error":{"code":"invalid_arguments","message":"--out is required"}}
```

## Verification model

The verdict has three states:

* `valid` — the signature is cryptographically intact, covers the document and
  the signing certificate chains to the supplied trust anchors.
* `unverified` — verification ran but could not establish trust, for example
  because no anchors were supplied.
* `invalid` — the document changed after signing, the signature is malformed,
  or the signature does not cover the whole document.

An invalid signature is a **successful verification**: exit 0 with
`verdict:"invalid"`. This keeps "the check could not run" separate from "the
document is bad".

A signature is accepted only when it has a `URI=""` reference whose transforms
are confined to enveloped-signature and XML canonicalization. This rejects
signature-wrapping attacks and detached or partial signatures. Trust anchors
are caller-supplied only; the operating system trust store is not consulted.
Timestamp anchors are supplied independently through `--tsa-roots`.

`signingTime` is the signer's claimed time. It is reported, not trusted as
independent evidence unless a valid timestamp is also present.

## Requirements

| Surface | Specification |
| --- | --- |
| 4D source | Project compatibilityVersion 2060; validated with 4D 20.7 LTS tool4d |
| Host installation | Dependency manager or component ZIP; requires a compatible 4D release |
| macOS CLI | macOS 12+; universal x86_64 + arm64 executable |
| Windows CLI | x64 only |
| Build toolchain | Go 1.26.10 in CI; source minimum Go 1.23; CGO disabled |
| Python tools | 3.10+ for the build and test helpers |

The `XAdES` release was accepted on macOS ARM64 4D, with native CLI tests on
macOS x64, macOS ARM64 and Windows x64. Intel macOS and Windows 4D host loading
were not exercised in that release.

## Scope and limits

* Enveloped XML signatures only. No detached, enveloping, counter-signature or
  ASiC containers.
* XAdES Baseline levels B-B and B-T only. B-LT and B-LTA are not implemented.
* No revocation checking (CRL/OCSP), archive timestamp validation or long-term
  validation data collection.
* No EU trusted list, qualified-status (eIDAS) claim, national profile or
  XAdES-EPES signature policy.
* Timestamps require an RFC 3161 HTTP endpoint reachable by the process.
* Operations are synchronous with a finite 30-second process timeout.
* Existing output files are never overwritten, and an already-signed document
  is not signed again.
* XML DTDs are rejected.
* The upstream `greatliontech/xmldsig` engine is an early v0.1.x release. It is
  vendored with a small external-key patch documented in
  [cli/third_party/xmldsig/PATCH.md](cli/third_party/xmldsig/PATCH.md).

## Build and test

Requirements for source development are Go 1.26.10 (the CI pin) and Python 3.10+.
The Go dependencies are vendored under `cli/vendor/`.

```sh
cd cli
go test ./...

cd ..
python3 -m unittest discover -s tests
python3 scripts/workflow_contract.py --root .
python3 scripts/generate_icons.py --check
```

Build the native CLI artifacts and assemble the component with the repository
helpers:

```sh
python3 scripts/build_cli.py --root . --target macos-arm64
python3 scripts/build_cli.py --root . --target macos-x64
python3 scripts/build_cli.py --root . --target windows-x64 --cross
python3 scripts/ci_config.py assemble --root .
```

For a full local acceptance run with the pinned free `tool4d`:

```sh
python3 scripts/ci_config.py download-tool4d --root .
python3 scripts/accept_local.py --root . --repository miyako/XAdES \
  --tool4d .tools/tool4d.app/Contents/MacOS/tool4d --cross
```

This produces `build/acceptance.json` and, when packaging succeeds,
`dist/XAdES.zip` with `dist/XAdES.acceptance.json`. A local Apple Silicon run
does not prove Intel macOS or Windows 4D host loading.

The 4D host fixture is under `tests/host/`; it exercises the real namespaced
classes, CLI failure modes and argument handling. The CLI contract vectors are
in [tests/cli-contract.json](tests/cli-contract.json), and the host assertion
registry is [tests/host/contract.json](tests/host/contract.json).

## Release and signing

The repository has four GitHub workflows:

* **CI** (`ci.yml`) — validation and optional nonpublishing component acceptance
  when the repository variable `FOURD_ENABLED=true` is set.
* **Bump version** (`bump-version.yml`) — commits synchronized source version
  metadata only.
* **Build** (`build.yml`) — the authorized main-only publication workflow.
* **Windows signing canary** (`windows-signing.yml`) — nonpublishing enrollment
  probe for the central Windows signing service.

Release versions and tags are prefix-free SemVer (`0.1.0`, not `v0.1.0`).
`release-policy.json` lists the versions that require macOS notarization and
Windows Authenticode signing. Build derives the version from source metadata,
builds and tests the native CLIs, runs the 4D source and compiled-host gates,
signs when the policy requires it, and creates the tag and release only after
the final artifacts pass validation.

The Windows executable is signed through
[miyako/4d-windows-signing](https://github.com/miyako/4d-windows-signing).
This repository is enrolled there for `xades.exe`. macOS releases are signed
with a Developer ID Application identity and notarized; the DMG is stapled and
the ZIP is repacked from the accepted DMG. See [AGENTS.md](AGENTS.md) for the
maintainer workflow and acceptance rules.

## Licensing

The repository is MIT-licensed; see [LICENSE](LICENSE). Third-party dependency
notices are shipped in `component/XAdES/Resources/licenses/` and the vendored
source under `cli/`. 4D and tool4d are separately licensed vendor tools and are
not included in the component.

## Workflow and release contract

The inherited workflow contract is `workflow-contract.json`. Before local
workflow tests or initialization, install its pinned parser dependency and run
the validator:

```sh
python3 -m pip install -r tooling/requirements-workflow.txt
python3 scripts/workflow_contract.py --root .
```

**Build** is the only component release dispatch. Its optional `mode` defaults
to `patch`; the integrated bump synchronizes `Info.plist` and the other source
version surfaces, then preflight, CI, acceptance, signing, and publication use
the bumped SHA and prefix-free tag. The separate `bump-version.yml` workflow is
retired. Release packages use `.4dbase/Contents/` with `Contents/Info.plist`.

For optional signing, follow the
[user-owned credential setup and reuse guide](AGENTS.md#user-owned-credential-setup-and-reuse).
The [scripts/set-release-secrets.sh](scripts/set-release-secrets.sh) helper is
user-run only; agents must not execute it or handle secret values.

Component tags are prefix-free SemVer (`0.1.0`, not `v0.1.0`). Follow4D
host-aligned distribution is a separate convention: LTS `20.2.3` and R-release
`20R3.2` examples do not imply component SemVer compatibility. See the
[official Follow 4D version reference](https://blog.4d.com/follow-4d-version-a-smarter-way-to-manage-your-dependencies/).

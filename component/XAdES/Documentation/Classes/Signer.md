# cs.XAdES.Signer

High-level XAdES signing and verification for 4D. The class names the output
file and translates CLI errors into plain-language messages. It never launches
the CLI itself; it delegates to `cs.XAdES.Toolkit`.

## Constructor

`cs.XAdES.Signer.new([$timestampServer : Text])`

`$timestampServer` is an optional RFC 3161 HTTP URL. When it is set, `sign`
produces B-T (B-B plus a signature timestamp) and `addTimestamp` uses it.

## Methods

| Method | Returns |
| --- | --- |
| `sign($document : 4D.File; $certificate : 4D.File; $password : Text; $output : 4D.File) : Object` | `{success, file, message}` or `{success:false, message, error}` |
| `verify($document : 4D.File; $trusted : 4D.File) : Object` | `{success, valid, status, signatures, message}`; `status` is `valid`, `unverified` or `invalid` |
| `addTimestamp($document : 4D.File; $output : 4D.File) : Object` | `{success, file, message}` or `{success:false, message, error}` |

`verify` sets `valid` to true only for the `valid` verdict. A `success:true`
answer with `valid:false` means the verification ran and the document is not
trusted and intact. Without `$trusted`, the verdict is `unverified`.

`sign` never overwrites `$output`; when `$output` is omitted the default is
`<name>.signed.xml` beside the input.

## Example

```4d
var $signer : cs.XAdES.Signer
$signer:=cs.XAdES.Signer.new()
$answer:=$signer.sign(File("/DATA/invoice.xml"); File("/DATA/me.p12"); $password; Null)
If ($answer.success)
  $answer:=$signer.verify($answer.file; File("/DATA/trusted.pem"))
  If ($answer.valid)
    ALERT($answer.message)
  End if
End if
```

## Protocol

The class calls `cs.XAdES.Toolkit`; its version probe returns:
`{"protocol":1,"version":"21.0.2"}`.

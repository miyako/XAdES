//%attributes = {"invisible":true}
var $ignored : Integer
var $parameter; $name; $target : Text
var $request; $result; $report : Object
var $tool : cs.XAdES.Toolkit
var $requestFile; $statusFile; $signed; $tampered; $hostSigned; $hostPrepared : 4D.File
var $fixtures : 4D.Folder
var $renamedExecutable : 4D.File
var $invalid : Variant
var HOST_StatusFile : 4D.File
var HOST_Phase : Text
var HOST_PreviousHandler : Text
$ignored:=Get database parameter(User param value; $parameter)
If (Is Windows)
	$requestFile:=File($parameter; fk platform path)
Else
	$requestFile:=File($parameter; fk posix path)
End if
$request:=JSON Parse($requestFile.getText())
If (Is Windows)
	$statusFile:=File($request.status; fk platform path)
Else
	$statusFile:=File($request.status; fk posix path)
End if
$statusFile.setText("{\"success\":false,\"phase\":\"starting\"}")
HOST_StatusFile:=$statusFile
HOST_Phase:="constructor"
HOST_PreviousHandler:=Method called on error(ek local)
ON ERR CALL("Host_error"; ek local)
$target:="macOS-universal"
If (Is Windows)
	$target:="Windows-x64"
End if
$tool:=cs.XAdES.Toolkit.new($target)
$fixtures:=$requestFile.parent.folder("fixtures")
$signed:=$fixtures.file("signed.xml")
$tampered:=$fixtures.file("tampered.xml")
$hostSigned:=$requestFile.parent.file("host-signed.xml")
$hostPrepared:=$requestFile.parent.file("host-prepared.xml")
$report:=New object("success"; True; "finished"; False; "cases"; New collection)
$report.compiled:=$tool._cli.compiled
HOST_Phase:="renamed executable"
If (Is Windows)
	$renamedExecutable:=File($request.executable; fk platform path)
Else
	$renamedExecutable:=File($request.executable; fk posix path)
End if
$report.renamedExecutable:=cs.XAdES._Process.new().execute($renamedExecutable; New collection("--version"))
If (Not($report.renamedExecutable.ok))
	$report.success:=False
End if
HOST_Phase:="feature cases"
If ($request.expectCompiled#$report.compiled)
	$report.success:=False
End if
// 1. version
$result:=$tool.version()
$report.version:=$result
$report.cases.push($result)
If (Not($result.ok))
	$report.success:=False
Else
	If ($result.value.version#"21.0.0")
		$report.success:=False
	End if
End if
// 2. sign a document with the bundled PKCS#12 identity
$result:=$tool.sign($fixtures.file("invoice.xml"); $hostSigned; $fixtures.file("signer.p12"); "test-password"; New object("level"; "B-B"))
$report.sign:=$result
If (Not($result.ok))
	$report.success:=False
End if
// 3. verify the signed fixture against its trusted certificate
$result:=$tool.verify($signed; New object("roots"; $fixtures.file("cert.pem")))
$report.verify:=$result
$report.cases.push($result)
If (Not($result.ok))
	$report.success:=False
End if
// 4. a tampered document is an invalid verdict, not a process error
$result:=$tool.verify($tampered; New object("roots"; $fixtures.file("cert.pem")))
$report.tampered:=$result
$report.cases.push($result)
If (Not($result.ok))
	$report.success:=False
End if
// 5. without trust anchors the verdict is unverified, never valid
$result:=$tool.verify($signed; Null)
$report.untrusted:=$result
$report.cases.push($result)
If (Not($result.ok))
	$report.success:=False
End if
// 6. external-key preparation returns a digest for the device to sign
$result:=$tool.prepare($fixtures.file("invoice.xml"); $hostPrepared; $fixtures.file("cert.pem"); New object("signingTime"; "2024-01-15T10:30:00Z"))
$report.prepare:=$result
If (Not($result.ok))
	$report.success:=False
End if
HOST_Phase:="invalid arguments"
$result:=$tool.verify($signed; New object("roots"; New object("not"; "a file")))
$report.invalid:=$result
If ($result.ok)
	$report.success:=False
End if
HOST_Phase:="missing executable"
$result:=cs.XAdES._CLI.new("missing-cli"; $target).execute(New collection("--version"))
$report.missing:=$result
If ($result.error.code#"missing_executable")
	$report.success:=False
End if
$result:=cs.XAdES.Toolkit.new("unsupported-arm-target").version()
$report.unsupported:=$result
If ($result.error.code#"unsupported_architecture")
	$report.success:=False
End if
HOST_Phase:="launch failure"
$result:=cs.XAdES._Process.new().execute($requestFile; New collection)
$report.launch:=$result
If ($result.error.code#"launch_failed")
	$report.success:=False
End if
HOST_Phase:="malformed protocol"
$report.protocol:=$tool._decode(New object("ok"; True; "stdout"; "not json"; "stderr"; ""; "exitCode"; 0))
$report.protocolTypes:=New collection
For each ($name; New collection("{\"protocol\":true,\"message\":\"invalid\"}"; "{\"protocol\":false,\"message\":\"invalid\"}"))
	$report.protocolTypes.push($tool._decode(New object("ok"; True; "stdout"; $name; "stderr"; ""; "exitCode"; 0)))
End for each
$report.protocolNull:=$tool._decode(New object("ok"; True; "stdout"; "{\"protocol\":null,\"message\":\"invalid\"}"; "stderr"; ""; "exitCode"; 0))
$report.protocolScalars:=New collection
For each ($name; New collection("true"; "false"; "null"; "1"; "[]"))
	$report.protocolScalars.push($tool._decode(New object("ok"; True; "stdout"; $name; "stderr"; ""; "exitCode"; 0)))
End for each
HOST_Phase:="File argument"
$result:=cs.XAdES._CLI.new("xades"; $target).execute(New collection("verify"; "--in"; $signed; "--roots"; $fixtures.file("cert.pem")); "")
$report.fileArgument:=$result
If (Not($result.ok))
	$report.success:=False
End if
$report.rejectedArguments:=New collection
HOST_Phase:="scalar arguments"
For each ($invalid; New collection(123; 1.25; True; False; Null; Current date; Current time; New collection; New object))
	$result:=cs.XAdES._Process.new().execute($requestFile; New collection($invalid))
	$report.rejectedArguments.push(New object("type"; Value type($invalid); "result"; $result))
	If ($result.ok | ($result.error.code#"invalid_argument"))
		$report.success:=False
	End if
End for each
$report.rejectedNul:=New collection
HOST_Phase:="NUL arguments"
For each ($name; New collection(Char(0)+"prefix"; "middle"+Char(0)+"suffix"; "trailing"+Char(0)))
	$result:=cs.XAdES._Process.new().execute($requestFile; New collection($name))
	$report.rejectedNul.push($result)
	If ($result.ok | ($result.error.code#"invalid_argument"))
		$report.success:=False
	End if
End for each
$report.missingFile:=cs.XAdES._Process.new().execute(Null; New collection)
$report.missingArguments:=cs.XAdES._Process.new().execute($requestFile; Null)
If ($report.missingFile.ok | ($report.missingFile.error.code#"invalid_argument"))
	$report.success:=False
End if
If ($report.missingArguments.ok | ($report.missingArguments.error.code#"invalid_argument"))
	$report.success:=False
End if
HOST_Phase:="Folder argument"
$result:=cs.XAdES._CLI.new("xades"; $target).execute(New collection("verify"; "--in"; $requestFile.parent); "")
$report.folderArgument:=$result
If ($result.ok)
	$report.success:=False
End if
$report.finished:=True
ON ERR CALL(HOST_PreviousHandler; ek local)
$statusFile.setText(JSON Stringify($report))
HOST_StatusFile:=Null
HOST_Phase:=""
HOST_PreviousHandler:=""
QUIT 4D

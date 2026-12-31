// High-level API: picks the platform, names the output, answers in plain language.
property _toolkit : cs.Toolkit
property timestampServer : Text

// $timestampServer: optional RFC 3161 URL. When set, signatures are timestamped.
Class constructor($timestampServer : Text)
	This._toolkit:=cs.Toolkit.new("")
	This.timestampServer:=$timestampServer

// $certificate: .p12 / .pfx file. $output: optional, "name.signed.xml" by default.
Function sign($document : 4D.File; $certificate : 4D.File; $password : Text; $output : 4D.File)->$answer : Object
	var $options; $result : Object
	If ($output=Null)
		$output:=$document.parent.file($document.name+".signed.xml")
	End if
	$options:=New object("level"; "B-B")
	If (This.timestampServer#"")
		$options.level:="B-T"
		$options.tsa:=This.timestampServer
	End if
	$result:=This._toolkit.sign($document; $output; $certificate; $password; $options)
	If ($result.ok)
		$answer:=New object("success"; True; "file"; $output; "message"; "The document was signed.")
	Else
		$answer:=This._failure($result)
	End if

// $trusted: PEM file with the authorities you trust (signers and timestamps).
// $answer.valid is True only when the file is intact AND the signer is trusted.
Function verify($document : 4D.File; $trusted : 4D.File)->$answer : Object
	var $options; $result : Object
	If ($trusted#Null)
		$options:=New object("roots"; $trusted; "tsaRoots"; $trusted)
	End if
	$result:=This._toolkit.verify($document; $options)
	If (Not($result.ok))
		$answer:=This._failure($result)
		$answer.valid:=False
		$answer.status:="error"
		return
	End if
	$answer:=New object("success"; True; "valid"; False; "status"; $result.value.verdict; "signatures"; $result.value.signatures)
	Case of
		: ($answer.status="valid")
			$answer.valid:=True
			$answer.message:="The signature is valid and the signer is trusted."
		: ($answer.status="unverified")
			$answer.message:="The signature could not be fully confirmed, for example because the signer is not in your trusted list."
		Else
			$answer.message:="Do not rely on this document. It was changed after signing, or the signature is not acceptable."
	End case

Function addTimestamp($document : 4D.File; $output : 4D.File)->$answer : Object
	var $result : Object
	If (This.timestampServer="")
		return New object("success"; False; "message"; "No timestamp server is configured.")
	End if
	$result:=This._toolkit.extend($document; $output; This.timestampServer)
	If ($result.ok)
		$answer:=New object("success"; True; "file"; $output; "message"; "A timestamp was added.")
	Else
		$answer:=This._failure($result)
	End if

Function _failure($result : Object)->$answer : Object
	var $message : Text
	Case of
		: ($result.error.code="bad_certificate")
			$message:="The certificate file or its password is not correct."
		: ($result.error.code="certificate_expired")
			$message:="The certificate has expired or is not valid yet."
		: ($result.error.code="already_signed")
			$message:="This document is already signed."
		: ($result.error.code="no_signature")
			$message:="This document has no signature."
		: ($result.error.code="output_exists")
			$message:="A file with the output name already exists."
		: ($result.error.code="invalid_xml")
			$message:="This file is not a readable XML document."
		: ($result.error.code="cannot_read_input")
			$message:="The document could not be opened."
		: ($result.error.code="timestamp_failed")
			$message:="The timestamp server could not be reached or refused the request."
		Else
			$message:="Something went wrong: "+$result.error.message
	End case
	$answer:=New object("success"; False; "message"; $message; "error"; $result.error)

// Runs the CLI and decodes protocol 1.
// Result: {ok: True; value} or {ok: False; error: {code; message}}
property _cli : cs._CLI

Class constructor($target : Text)
	If ($target="")
		$target:="macOS-universal"
		If (Is Windows)
			$target:="Windows-x64"
		End if
	End if
	This._cli:=cs._CLI.new("xades"; $target)

Function _run($arguments : Collection; $input : Text)->$result : Object
	var $result : Object
	$result:=This._cli.execute($arguments; $input)
	$result:=This._decode($result)

Function _decode($raw : Object)->$result : Object
	var $payload : Object
	$result:=$raw
	If ($result.ok)
		$payload:=This._parse($result.stdout)
		If ($payload=Null)
			$result.ok:=False
			$result.error:=New object("code"; "invalid_protocol"; "message"; "Unexpected CLI response")
		Else
			$result.value:=$payload
		End if
	Else
		// Replace the generic "cli_error" with the CLI's own code and message
		If ($result.error.code="cli_error")
			$payload:=This._parse($result.stderr)
			If ($payload#Null)
				$result.error:=$payload.error
			End if
		End if
	End if

Function _parse($json : Text)->$payload : Object
	var $value : Variant
	var $previous : Text
	var CLI_LastErrors : Collection
	$previous:=Method called on error(ek local)
	CLI_LastErrors:=Null
	ON ERR CALL("_CaptureError"; ek local)
	$value:=JSON Parse($json)
	ON ERR CALL($previous; ek local)
	If ((CLI_LastErrors=Null) & (Value type($value)=Is object))
		If ((Value type($value.protocol)=Is longint) | (Value type($value.protocol)=Is real))
			If ($value.protocol=1)
				$payload:=$value
			End if
		End if
	End if
	CLI_LastErrors:=Null

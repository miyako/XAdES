// Low-level API: one function per CLI command. Nothing is reworded.
Class extends _Tool

Class constructor($target : Text)
	Super($target)

Function version()->$result : Object
	$result:=This._run(New collection("--version"); "")

// $options: {level: "B-B"|"B-T"; tsa: Text; signingTime: Text (RFC 3339)}
Function sign($input : 4D.File; $output : 4D.File; $p12 : 4D.File; $password : Text; $options : Object)->$result : Object
	var $args : Collection
	$args:=New collection("sign"; "--in"; $input; "--out"; $output; "--p12"; $p12; "--password-stdin")
	This._add($args; $options; "level"; "--level")
	This._add($args; $options; "tsa"; "--tsa")
	This._add($args; $options; "signingTime"; "--signing-time")
	$result:=This._run($args; $password)

// $options: {roots: 4D.File (PEM); tsaRoots: 4D.File (PEM)}
// ok=True means "verification ran". Read value.verdict for the answer.
Function verify($input : 4D.File; $options : Object)->$result : Object
	var $args : Collection
	$args:=New collection("verify"; "--in"; $input)
	This._add($args; $options; "roots"; "--roots")
	This._add($args; $options; "tsaRoots"; "--tsa-roots")
	$result:=This._run($args; "")

// Adds a signature timestamp (B-B to B-T)
Function extend($input : 4D.File; $output : 4D.File; $tsa : Text)->$result : Object
	$result:=This._run(New collection("extend"; "--in"; $input; "--out"; $output; "--tsa"; $tsa); "")

// Two-phase signing for smart cards, HSMs and remote signing services.
// value.digest (base64) is what the external device must sign.
Function prepare($input : 4D.File; $output : 4D.File; $certificate : 4D.File; $options : Object)->$result : Object
	var $args : Collection
	$args:=New collection("prepare"; "--in"; $input; "--out"; $output; "--cert"; $certificate)
	This._add($args; $options; "signingTime"; "--signing-time")
	$result:=This._run($args; "")

// $signature: base64. RSA PKCS#1 v1.5 bytes, or raw r||s for ECDSA (not DER).
Function finalize($prepared : 4D.File; $output : 4D.File; $signature : Text)->$result : Object
	$result:=This._run(New collection("finalize"; "--in"; $prepared; "--out"; $output; "--signature"; $signature); "")

Function _add($args : Collection; $options : Object; $property : Text; $flag : Text)
	If ($options#Null)
		If ($options[$property]#Null)
			$args.push($flag; $options[$property])
		End if
	End if

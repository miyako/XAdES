// Command xades: protocol-1 XAdES wrapper over github.com/greatliontech/xmldsig.
// stdout: one JSON line on success. stderr: one JSON error line. Exit 0/1/2.
// An invalid signature is a successful verification (exit 0), not a CLI error.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/greatliontech/xmldsig"
	"software.sslmate.com/src/go-pkcs12"
)

const version = "21.0.2"

type fail struct {
	code, msg string
	exit      int
}

func (f fail) Error() string { return f.msg }

func bad(msg string) error              { return fail{"invalid_arguments", msg, 2} }
func wrap(code string, err error) error { return fail{code, err.Error(), 1} }

type opts struct {
	in, out, p12, cert, roots, tsa, tsaRoots, signature, level, signingTime string
	passwordStdin                                                           bool
}

func main() {
	result, err := run(os.Args[1:])
	if err != nil {
		f := fail{"operation_failed", err.Error(), 1}
		errors.As(err, &f)
		json.NewEncoder(os.Stderr).Encode(map[string]any{"protocol": 1,
			"error": map[string]string{"code": f.code, "message": f.msg}})
		os.Exit(f.exit)
	}
	result["protocol"] = 1
	json.NewEncoder(os.Stdout).Encode(result)
}

func run(args []string) (map[string]any, error) {
	if len(args) == 0 {
		return nil, bad("expected: sign|verify|extend|prepare|finalize|--version")
	}
	if args[0] == "--version" {
		return map[string]any{"version": version}, nil
	}
	var o opts
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for name, p := range map[string]*string{"in": &o.in, "out": &o.out, "p12": &o.p12, "cert": &o.cert,
		"roots": &o.roots, "tsa": &o.tsa, "tsa-roots": &o.tsaRoots, "signature": &o.signature,
		"signing-time": &o.signingTime} {
		fs.StringVar(p, name, "", "")
	}
	fs.StringVar(&o.level, "level", "B-B", "")
	fs.BoolVar(&o.passwordStdin, "password-stdin", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 || o.in == "" {
		return nil, bad("unknown, missing or stray argument (--in is required)")
	}
	if args[0] != "verify" && o.out == "" {
		return nil, bad("--out is required")
	}
	if o.level != "B-B" && o.level != "B-T" {
		return nil, bad("--level must be B-B or B-T")
	}
	if (o.level == "B-T" || args[0] == "extend") && o.tsa == "" {
		return nil, bad("--tsa URL is required for a timestamp")
	}
	data, err := os.ReadFile(o.in)
	if err != nil {
		return nil, wrap("cannot_read_input", err)
	}
	doc, err := xmldsig.Parse(data) // DTDs are rejected by default
	if err != nil {
		return nil, wrap("invalid_xml", err)
	}
	switch args[0] {
	case "sign":
		return sign(doc, o)
	case "verify":
		return verify(doc, o)
	case "extend":
		return extend(doc, o)
	case "prepare":
		return prepare(doc, o)
	case "finalize":
		return finalize(doc, o)
	}
	return nil, bad("unknown command")
}

func properties(o opts) (*xmldsig.XAdESProperties, error) {
	t := time.Now().UTC().Truncate(time.Second)
	if o.signingTime != "" {
		var err error
		if t, err = time.Parse(time.RFC3339, o.signingTime); err != nil {
			return nil, bad("--signing-time must be RFC 3339")
		}
	}
	return &xmldsig.XAdESProperties{SigningTime: t}, nil
}

func signDocument(doc *xmldsig.Document, key crypto.PrivateKey, certs []*x509.Certificate, o opts, method xmldsig.AlgorithmID) (*xmldsig.Element, error) {
	// A second enveloped signature over URI="" would silently break the first one.
	if len(xmldsig.FindSignatures(doc.Root())) > 0 {
		return nil, fail{"already_signed", "document already contains a signature", 1}
	}
	props, err := properties(o)
	if err != nil {
		return nil, err
	}
	s := &xmldsig.Signer{Key: key, Certs: certs, XAdES: props, SignatureMethod: method}
	el, err := s.SignEnveloped(doc, doc.Root())
	if err != nil {
		return nil, wrap("signing_failed", err)
	}
	return el, nil
}

func sign(doc *xmldsig.Document, o opts) (map[string]any, error) {
	if o.p12 == "" {
		return nil, bad("--p12 is required")
	}
	password := ""
	if o.passwordStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, wrap("cannot_read_password", err)
		}
		password = strings.TrimRight(line, "\r\n")
	}
	raw, err := os.ReadFile(o.p12)
	if err != nil {
		return nil, wrap("bad_certificate", err)
	}
	key, leaf, chain, err := pkcs12.DecodeChain(raw, password)
	if err != nil {
		return nil, wrap("bad_certificate", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fail{"certificate_expired", "certificate is expired or not yet valid", 1}
	}
	el, err := signDocument(doc, key, append([]*x509.Certificate{leaf}, chain...), o, "") // "" = derived from the key type
	if err != nil {
		return nil, err
	}
	if o.level == "B-T" {
		if err := timestamp(doc, el, o.tsa); err != nil {
			return nil, err
		}
	}
	return save(doc, o.out, map[string]any{"level": o.level, "signer": leaf.Subject.String()})
}

func timestamp(doc *xmldsig.Document, el *xmldsig.Element, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := xmldsig.ExtendT(doc, el, xmldsig.NewHTTPTSAClient(url), xmldsig.ExtendTOptions{Context: ctx})
	if err != nil {
		return wrap("timestamp_failed", err)
	}
	return nil
}

func extend(doc *xmldsig.Document, o opts) (map[string]any, error) {
	sigs := xmldsig.FindSignatures(doc.Root())
	if len(sigs) != 1 {
		return nil, fail{"no_signature", "expected exactly one signature", 1}
	}
	if err := timestamp(doc, sigs[0], o.tsa); err != nil {
		return nil, err
	}
	return save(doc, o.out, map[string]any{"level": "B-T"})
}

// coversDocument guards against signature wrapping: only a URI="" reference with
// harmless transforms counts as "the whole file is signed".
func coversDocument(el *xmldsig.Element) bool {
	sig, err := xmldsig.ParseSignature(el)
	if err != nil {
		return false
	}
	allowed := map[string]bool{
		"http://www.w3.org/2000/09/xmldsig#enveloped-signature": true,
		"http://www.w3.org/2001/10/xml-exc-c14n#":               true,
		"http://www.w3.org/TR/2001/REC-xml-c14n-20010315":       true,
		"http://www.w3.org/2006/12/xml-c14n11":                  true,
	}
next:
	for _, r := range sig.SignedInfo.References {
		if !r.HasURI || r.URI != "" {
			continue
		}
		for _, t := range r.Transforms {
			if !allowed[string(t.Algorithm)] {
				continue next
			}
		}
		return true
	}
	return false
}

func pool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil // no trust anchors => INDETERMINATE, never the OS store
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, wrap("bad_certificate", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(raw) {
		return nil, fail{"bad_certificate", "no PEM certificate in trust file", 1}
	}
	return p, nil
}

func report(doc *xmldsig.Document, el *xmldsig.Element, v *xmldsig.Verifier) map[string]any {
	r := v.Validate(doc, el, xmldsig.ProcessWithTime)
	covers := coversDocument(el)
	verdict := "unverified"
	switch {
	case r.Indication == xmldsig.Failed || !covers:
		verdict = "invalid"
	case r.Indication == xmldsig.Passed:
		verdict = "valid"
	}
	m := map[string]any{"verdict": verdict, "coversDocument": covers,
		"indication": r.Indication.String(), "subIndication": ""}
	if r.SubIndication != xmldsig.NoSubIndication {
		m["subIndication"] = r.SubIndication.String()
	}
	if r.SigningCert != nil {
		m["signer"] = r.SigningCert.Subject.String()
	}
	if r.XAdES != nil && r.XAdES.HasSigningTime {
		m["signingTime"] = r.XAdES.SigningTime.UTC().Format(time.RFC3339) // claimed by signer
	}
	if level, ok := xmldsig.DetectBaseline(el); ok {
		m["level"] = level.String()
	}
	return m
}

func verify(doc *xmldsig.Document, o opts) (map[string]any, error) {
	roots, err := pool(o.roots)
	if err != nil {
		return nil, err
	}
	tsaRoots, err := pool(o.tsaRoots)
	if err != nil {
		return nil, err
	}
	v := &xmldsig.Verifier{Roots: roots, TSARoots: tsaRoots}
	sigs := xmldsig.FindSignatures(doc.Root())
	if len(sigs) == 0 {
		return nil, fail{"no_signature", "document is not signed", 1}
	}
	rank := map[string]int{"valid": 0, "unverified": 1, "invalid": 2}
	overall, list := "valid", []map[string]any{}
	for _, el := range sigs {
		m := report(doc, el, v)
		if rank[m["verdict"].(string)] > rank[overall] {
			overall = m["verdict"].(string)
		}
		list = append(list, m)
	}
	return map[string]any{"verdict": overall, "signatures": list}, nil
}

// external stands in for a smart card / HSM: it records what has to be signed
// and returns a placeholder that "finalize" replaces. SignatureValue is not
// covered by SignedInfo, so no state is needed between the two calls.
type external struct {
	pub        crypto.PublicKey
	signedInfo []byte
}

func (e *external) Public() crypto.PublicKey { return e.pub }

func (e *external) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("external key")
}

// SignExternal is the hook added by the patch in third_party/xmldsig.
func (e *external) SignExternal(data []byte) ([]byte, error) {
	e.signedInfo = append([]byte(nil), data...)
	switch k := e.pub.(type) {
	case *rsa.PublicKey:
		return make([]byte, k.Size()), nil
	case *ecdsa.PublicKey:
		return make([]byte, 2*((k.Curve.Params().N.BitLen()+7)/8)), nil
	}
	return nil, errors.New("external signing supports RSA and ECDSA only")
}

func externalMethod(pub crypto.PublicKey) (xmldsig.AlgorithmID, crypto.Hash) {
	if k, ok := pub.(*ecdsa.PublicKey); ok {
		switch k.Curve {
		case elliptic.P384():
			return xmldsig.AlgECDSASHA384, crypto.SHA384
		case elliptic.P521():
			return xmldsig.AlgECDSASHA512, crypto.SHA512
		}
		return xmldsig.AlgECDSASHA256, crypto.SHA256
	}
	return xmldsig.AlgRSASHA256, crypto.SHA256
}

func prepare(doc *xmldsig.Document, o opts) (map[string]any, error) {
	raw, err := os.ReadFile(o.cert)
	if err != nil {
		return nil, wrap("bad_certificate", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fail{"bad_certificate", "--cert must be a PEM certificate", 1}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, wrap("bad_certificate", err)
	}
	e := &external{pub: cert.PublicKey}
	method, hash := externalMethod(cert.PublicKey)
	_, err = signDocument(doc, e, []*x509.Certificate{cert}, o, method)
	if err != nil {
		return nil, err
	}
	h := hash.New()
	h.Write(e.signedInfo)
	return save(doc, o.out, map[string]any{
		"digest":          base64.StdEncoding.EncodeToString(h.Sum(nil)),
		"digestAlgorithm": hash.String(),
		"signatureMethod": string(method)})
}

// finalize expects the XMLDSig encoding: RSA signature bytes, or raw r||s for
// ECDSA (what PKCS#11 returns; DER from OpenSSL must be converted first).
func finalize(doc *xmldsig.Document, o opts) (map[string]any, error) {
	value, err := base64.StdEncoding.DecodeString(o.signature)
	if err != nil || len(value) == 0 {
		return nil, bad("--signature must be base64")
	}
	sigs := xmldsig.FindSignatures(doc.Root())
	if len(sigs) != 1 {
		return nil, fail{"no_signature", "expected exactly one prepared signature", 1}
	}
	node := sigs[0].Etree().FindElement("./SignatureValue")
	if node == nil {
		return nil, fail{"no_signature", "SignatureValue not found", 1}
	}
	node.SetText(base64.StdEncoding.EncodeToString(value))
	m := report(doc, sigs[0], &xmldsig.Verifier{})
	if m["verdict"] == "invalid" {
		return nil, fail{"signature_mismatch", "signature does not match the prepared document", 1}
	}
	return save(doc, o.out, map[string]any{"level": "B-B"})
}

// save never overwrites, which also protects the input file.
func save(doc *xmldsig.Document, path string, result map[string]any) (map[string]any, error) {
	data, err := doc.Bytes()
	if err != nil {
		return nil, wrap("write_failed", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		return nil, fail{"output_exists", "output file already exists", 1}
	} else if err != nil {
		return nil, wrap("write_failed", err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		os.Remove(path)
		return nil, wrap("write_failed", err)
	}
	result["output"] = path
	return result, nil
}

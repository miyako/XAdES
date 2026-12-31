module xades

go 1.26.4

require (
	github.com/greatliontech/xmldsig v0.1.1
	software.sslmate.com/src/go-pkcs12 v0.5.0
)

require (
	github.com/beevik/etree v1.6.0 // indirect
	github.com/digitorus/pkcs7 v0.0.0-20250730155240-ffadbf3f398c // indirect
	github.com/digitorus/timestamp v0.0.0-20250524132541-c45532741eea // indirect
	golang.org/x/crypto v0.53.0 // indirect
)

// The GitHub mirrors below were needed because the build sandbox had no Go module
// proxy. To use canonical sources, delete those three lines and run "go mod tidy".
replace (
	github.com/greatliontech/xmldsig => ./third_party/xmldsig
	golang.org/x/crypto => github.com/golang/crypto v0.53.0
	pgregory.net/rapid => github.com/flyingmutant/rapid v1.3.0
	software.sslmate.com/src/go-pkcs12 => github.com/SSLMate/go-pkcs12 v0.5.0
)


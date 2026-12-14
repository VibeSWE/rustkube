// goparse: Go oracle for the csr-vap-proof r10 cases. For each CSR file (PEM or DER) prints
// "<file> REJECT <err>" when crypto/x509.ParseCertificateRequest refuses it, else "<file> ACCEPT <hex>"
// with the subject bytes Go's signer would write (asn1.Marshal(Subject.ToRDNSequence())).
package main

import (
	"runtime"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-version" {
		fmt.Println(runtime.Version())
		return
	}
	for _, p := range os.Args[1:] {
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Printf("%s ERROR %v\n", p, err)
			continue
		}
		if blk, _ := pem.Decode(b); blk != nil {
			b = blk.Bytes
		}
		csr, err := x509.ParseCertificateRequest(b)
		if err != nil {
			fmt.Printf("%s REJECT %v\n", p, err)
			continue
		}
		der, err := asn1.Marshal(csr.Subject.ToRDNSequence())
		if err != nil {
			fmt.Printf("%s ACCEPT marshal-error %v\n", p, err)
			continue
		}
		fmt.Printf("%s ACCEPT %s\n", p, hex.EncodeToString(der))
	}
}

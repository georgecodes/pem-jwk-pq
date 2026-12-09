// Command pem-jwk-pq converts keys between PEM and JWK, in either direction,
// including post-quantum algorithms (ML-DSA, ML-KEM, SLH-DSA).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/georgecodes/pem-jwk-pq/internal/convert"
	"github.com/georgecodes/pem-jwk-pq/internal/jwk"
)

var version = "dev"

type extraFlags []jwk.Member

func (e *extraFlags) String() string { return "" }
func (e *extraFlags) Set(s string) error {
	name, val, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return fmt.Errorf("expected name=value, got %q", s)
	}
	var v any = val
	// Accept JSON values (arrays, objects, numbers, booleans); anything else
	// is a plain string.
	if len(val) > 0 && strings.ContainsAny(val[:1], "[{0123456789-tfn\"") {
		var parsed any
		if err := json.Unmarshal([]byte(val), &parsed); err == nil {
			v = parsed
		}
	}
	*e = append(*e, jwk.Member{Key: name, Value: v})
	return nil
}

func main() {
	fs := flag.NewFlagSet("pem-jwk-pq", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var opts convert.Options
	var extras extraFlags
	var outPath string
	var showVersion bool
	fs.BoolVar(&opts.PublicOnly, "pub", false, "emit the public key only")
	fs.StringVar(&opts.Kid, "kid", "", "set the JWK \"kid\" to this value (PEM -> JWK)")
	fs.BoolVar(&opts.AddKid, "thumbprint", false, "set the JWK \"kid\" to its RFC 7638 thumbprint (PEM -> JWK)")
	fs.Var(&extras, "add", "extra JWK member name=value; repeatable, JSON values accepted (PEM -> JWK)")
	fs.BoolVar(&opts.Compact, "compact", false, "single-line JSON output (PEM -> JWK)")
	fs.BoolVar(&opts.Traditional, "traditional", false, "PKCS#1 / SEC1 PEM for RSA and EC instead of PKCS#8 (JWK -> PEM)")
	fs.StringVar(&outPath, "o", "", "write output to this file instead of stdout")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: pem-jwk-pq [options] [file]

Converts PEM to JWK, or JWK (or a JWK Set) to PEM. The direction is detected
from the input. Reads from stdin when no file is given.

Supported: RSA, EC (P-256/384/521), OKP (Ed25519, Ed448, X25519, X448),
AKP (ML-DSA-44/65/87, ML-KEM-512/768/1024, SLH-DSA-*).

Options:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if showVersion {
		fmt.Println("pem-jwk-pq", version)
		return
	}
	opts.Extras = extras
	if opts.Kid != "" && opts.AddKid {
		fatal(errors.New("-kid and -thumbprint are mutually exclusive"))
	}

	var input []byte
	var err error
	switch fs.NArg() {
	case 0:
		input, err = io.ReadAll(os.Stdin)
	case 1:
		input, err = os.ReadFile(fs.Arg(0))
	default:
		fs.Usage()
		os.Exit(2)
	}
	if err != nil {
		fatal(err)
	}

	out, err := convert.Convert(input, opts)
	if err != nil {
		fatal(err)
	}
	if convert.Detect(input) == convert.ToJWK {
		out = append(out, '\n')
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, out, 0o600); err != nil {
			fatal(err)
		}
		return
	}
	os.Stdout.Write(out)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "pem-jwk-pq:", err)
	os.Exit(1)
}

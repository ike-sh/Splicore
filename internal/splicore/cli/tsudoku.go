package cli

import (
	"flag"
	"io"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// Generate a fresh identity locally. Only public server parameters are accepted on argv.
func tsudokuCLI(args []string, out, errOut io.Writer) int {
	invalid := func() int {
		return failure(errOut, identity.Err(identity.Invalid, "expected tsudoku keygen or tsudoku client --server host:port --server-key public-key"))
	}
	if len(args) == 0 {
		return invalid()
	}
	var v module.URI
	switch args[0] {
	case "keygen":
		if len(args) != 1 {
			return invalid()
		}
	case "client":
		f := flag.NewFlagSet("tsudoku client", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		server := f.String("server", "", "server host:port")
		f.StringVar(&v.Options.ServerKey, "server-key", "", "server public key")
		f.StringVar(&v.Options.UDP, "udp", "on", "on, off or force")
		f.BoolVar(&v.Options.LowEntropy, "low-entropy", false, "alternate encoding")
		f.Float64Var(&v.Options.PaddingRate, "padding-rate", 0, "padding rate")
		f.StringVar(&v.Options.HTTPHT, "httpht", "", "HTTPHT URL prefix")
		f.IntVar(&v.Options.Conns, "conns", 2, "session pool size")
		f.StringVar(&v.Name, "name", "", "client display name")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || v.Options.Conns < 1 {
			return invalid()
		}
		ep, err := module.ParseServer(*server)
		if err != nil {
			return invalid()
		}
		v.Endpoint = ep
	default:
		return invalid()
	}
	private, public := session.GenerateKey()
	credential, err := session.Credential(private)
	if err != nil {
		return failure(errOut, identity.Err(identity.Unavailable, "tsudoku key generation failed"))
	}
	data := map[string]string{"private_key": private, "public_key": public, "credential": credential}
	if args[0] == "client" {
		v.PrivateKey = secret.New(private)
		link, e := module.EncodeURI(v)
		if e != nil {
			return invalid()
		}
		data["uri"] = link
	}
	return outputJSON(out, data)
}

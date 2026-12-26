package cli

import (
	"bytes"
	"encoding/json"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
	"strings"
	"testing"
)

func TestTSudokuOfflineProvisioning(t *testing.T) {
	run := func(args ...string) map[string]string {
		t.Helper()
		var out, errOut bytes.Buffer
		var result map[string]string
		if Run(t.Context(), append([]string{"tsudoku"}, args...), &out, &errOut, Dependencies{}) != 0 || errOut.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil {
			t.Fatal("provisioning failed")
		}
		pub, e := session.PublicKey(result["private_key"])
		cred, err := session.Credential(result["private_key"])
		if e != nil || err != nil || result["public_key"] != pub || result["credential"] != cred {
			t.Fatal("inconsistent identity")
		}
		return result
	}
	srv := run("keygen")
	cl := run("client", "--server", "[::1]:443", "--server-key", srv["public_key"], "--udp", "force", "--name", "example")
	parsed, e := module.ParseURI(cl["uri"])
	if e != nil || parsed.PrivateKey.Reveal() != cl["private_key"] || parsed.Options.ServerKey != srv["public_key"] || parsed.Options.UDP != "force" || parsed.Name != "example" {
		t.Fatal("bad client link")
	}
	var a, b bytes.Buffer
	if Run(t.Context(), []string{"tsudoku", "client", "--private-key", cl["private_key"]}, &a, &b, Dependencies{}) == 0 || a.Len() != 0 || strings.Contains(b.String(), cl["private_key"]) {
		t.Fatal("accepted or echoed private key argument")
	}
}

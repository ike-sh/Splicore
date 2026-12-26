package tsudoku

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

func TestTSudokuLinksAndCredentials(t *testing.T) {
	sk, pub := session.GenerateKey()
	k, _ := session.GenerateKey()
	cred, _ := session.Credential(k)
	for _, mode := range []string{"off", "on", "force"} {
		v := URI{Name: "test 1", Endpoint: access.Endpoint{Host: "2001:db8::7", Port: 443}, PrivateKey: secret.New(k), Options: ClientOptions{ServerKey: pub, UDP: mode, LowEntropy: true, PaddingRate: .1, HTTPHT: "https://cover.example/m", Conns: 3}}
		raw, e := EncodeURI(v)
		if e != nil {
			t.Fatal(e)
		}
		for _, link := range []string{raw, "t" + raw} {
			got, e := ParseURI(link)
			if e != nil || got.Name != v.Name || got.Options != v.Options || got.Endpoint != v.Endpoint || got.PrivateKey.Reveal() != k {
				t.Fatal("link roundtrip", mode, e)
			}
			if strings.Contains(fmt.Sprintf("%#v", got), k) {
				t.Fatal("formatted private key")
			}
		}
	}
	base := "sudoku://" + pub + ":" + k + "@example.org:443"
	v, e := ParseURI(base)
	if e != nil || v.Options.UDP != "on" || v.Options.Conns != 2 {
		t.Fatal("upstream defaults", e)
	}
	for i, raw := range []string{base + "?udp=off&udp=on", base + "?udp=true", base + "?mode=direct", base + "?low-entropy=null", base + "?padding-rate=2", base + "?conns=0", base + "?rules=x", base + "?expose=x", base + "?httpht=" + url.QueryEscape(`{"enable":true,"host":"https://user:pass@example.org"}`), base + "?udp=force&httpht=" + url.QueryEscape(`{"enable":true}`), base + "?udp=%zz", base + "/path", strings.Replace(base, k, cred, 1)} {
		if _, e := ParseURI(raw); e == nil || strings.Contains(e.Error(), k) {
			t.Fatal("invalid or sensitive link handling", i)
		}
	}
	a := access.Endpoint{Host: "127.0.0.1", Port: 443}
	doc := map[string]any{"schema": 1, "listener": a, "display_endpoint": a, "private_key": sk, "name": "example", "settings": map[string]any{}, "users": []any{map[string]any{"account_name": "alice", "key": cred}}}
	build := func(want bool) {
		t.Helper()
		b, _ := json.Marshal(doc)
		d, e := (Module{}).DecodeCreation(b)
		if (e == nil) != want {
			t.Fatal("invalid creation result", e)
		}
		if want && (strings.Contains(string(d.Settings), sk) || len(d.ServerPayloads) != 1 || len(d.AdditionalTransports) != 1) {
			t.Fatal("secret or listener split")
		}
	}
	build(true)
	doc["users"] = []any{map[string]any{"account_name": "A", "key": cred}, map[string]any{"account_name": "B", "key": cred}}
	build(false)
	doc["users"] = []any{map[string]any{"account_name": "A", "key": k}}
	build(false)
	for _, b := range []string{`{"udp":"force","httpht":true}`, `{"udp":"no"}`, `{"udp":null}`, `{"udp":"on","udp":"off"}`, `{"fallback":"file:///tmp"}`, `{"private_key":"bad"}`, `{"max_sessions":0}`, `{"max_streams":2048}`, `{"padding_rate":-1}`} {
		if _, e := Decode([]byte(b)); e == nil {
			t.Fatal("accepted invalid settings")
		}
	}
}

func TestTSudokuBandwidthSettings(t *testing.T) {
	for _, s := range []string{"null", "[]", "[1]", "[1,2,3]", "[null,1]", "[1,-1]", "[1,1e309]", "[1,1e-9]", "[1,1000001]"} {
		if _, err := Bandwidth([]byte(s)); err == nil {
			t.Fatal("invalid rate accepted", s)
		}
	}
	if p, err := Bandwidth([]byte("[0,0]")); err != nil || p != nil {
		t.Fatal("zero must mean unlimited")
	}
	p, err := Bandwidth([]byte("[1.25,0]"))
	if err != nil || p.UploadBps != nil || p.DownloadBps == nil || *p.DownloadBps != 1250000 {
		t.Fatal("bandwidth units or direction")
	}
	sk, _ := session.GenerateKey()
	k, _ := session.GenerateKey()
	key, _ := session.Credential(k)
	ep := access.Endpoint{Host: "127.0.0.1", Port: 443}
	user := map[string]any{"account_name": "test", "key": key, "traffic_policy": map[string]any{"quota_bytes": 1, "upload_bps": 1}}
	doc := map[string]any{"schema": 1, "name": "limited", "private_key": sk, "settings": map[string]any{}, "listener": ep, "display_endpoint": ep, "users": []any{user}, "policy_mode": "metadata_only"}
	b, _ := json.Marshal(doc)
	draft, err := (Module{}).DecodeCreation(b)
	if err != nil || EnforcesBandwidth(Key(), draft.Settings) || EnforcesBandwidth(Key(), []byte("{}")) {
		t.Fatal("metadata-only policy enabled", err)
	}
	user["bandwidth"] = []int{1, 2}
	b, _ = json.Marshal(doc)
	if _, err = (Module{}).DecodeCreation(b); err == nil {
		t.Fatal("mixed policy accepted")
	}
	delete(user, "traffic_policy")
	b, _ = json.Marshal(doc)
	if _, err = (Module{}).DecodeCreation(b); err == nil {
		t.Fatal("silently ignored bandwidth")
	}
}

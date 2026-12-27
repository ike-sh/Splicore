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

func TestTSudokuLinkEndpoints(t *testing.T) {
	_, pub := session.GenerateKey()
	k, _ := session.GenerateKey()
	base := "sudoku://" + pub + ":" + k + "@"
	httpht := func(host string) string {
		data, _ := json.Marshal(httpConfig{Enable: true, Host: host})
		return "httpht=" + url.QueryEscape(string(data))
	}
	for _, tc := range []struct {
		query string
		want  access.Endpoint
	}{
		{"example.org:81?listen=" + url.QueryEscape(`"[::1]:1080"`), access.Endpoint{Host: "example.org", Port: 81}},
		{"?" + httpht("https://[2001:db8::2]/path") + "&listen=localhost:1080", access.Endpoint{Host: "2001:db8::2", Port: 443}},
		{"?" + httpht("http://127.0.0.1:8080/dir%20one") + "&listen=:1080", access.Endpoint{Host: "127.0.0.1", Port: 8080}},
	} {
		got, err := ParseURI(base + tc.query)
		if err != nil || got.Endpoint != tc.want || !got.IgnoredListen {
			t.Fatal("invalid local option or derived endpoint", err)
		}
		link, err := EncodeURI(got)
		if err != nil || strings.Contains(link, "listen") {
			t.Fatal("client-local option in exported URI")
		}
		again, err := ParseURI(link)
		if err != nil || again.Endpoint != got.Endpoint || again.Options != got.Options || again.IgnoredListen {
			t.Fatal("canonical export changed the destination")
		}
	}
	for i, suffix := range []string{
		"", "?listen=localhost:1080", "?httpht=" + url.QueryEscape(`{"enable":false}`),
		"?" + httpht(""), "?" + httpht("http://example.org") + "&udp=force",
		"?" + httpht("https://user:secret@cdn.example.org"), "?" + httpht("https://host:"),
		"?" + httpht("https://host:0"), "?" + httpht("https://host:65536"),
		"?" + httpht("https://host/#x"), "?" + httpht("https://host/?x=y"),
		"?" + httpht("ftp://host/path"), "?" + httpht("https://[::1%25eth0]:443"),
		"?" + httpht("https://[not-ipv6]:443"), "?" + httpht("https://2001:db8::1:443"),
		"bad?" + httpht("https://valid.example"), ":443?" + httpht("https://valid.example"),
		"host:0?" + httpht("https://valid.example"), "?" + httpht("https://host") + "&" + httpht("https://other"),
	} {
		if _, err := ParseURI(base + suffix); err == nil || strings.Contains(err.Error(), k) {
			t.Fatal("invalid or sensitive HTTPHT link", i)
		}
	}
	for i, listen := range []string{"", "null", "false", "localhost", ":0", ":65536", "127.0.0.1:-1", "127.0.0.1:80\n", "a:8:9", "user@host:80", "http://host:80", `"host:80"x`, "[invalid]:443"} {
		if _, err := ParseURI(base + "server.example:443?listen=" + url.QueryEscape(listen)); err == nil || strings.Contains(err.Error(), k) {
			t.Fatal("invalid or sensitive listen option", i)
		}
	}
	if _, err := ParseURI(base + "server.example:443?listen=:80&listen=:81"); err == nil {
		t.Fatal("duplicate listen option")
	}
}

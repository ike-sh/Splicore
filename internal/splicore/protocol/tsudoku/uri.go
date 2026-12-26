package tsudoku

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// Keep generated links within the node provider import budget.
const maxLink = 4096

type URI struct {
	Name       string
	Endpoint   access.Endpoint
	Options    ClientOptions
	PrivateKey secret.Value
}

func (URI) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("TSudokuURI{[REDACTED]}")) }

type httpConfig struct {
	Enable bool   `json:"enable"`
	Host   string `json:"host,omitempty"`
}

func (v URI) validate() error {
	b, _ := json.Marshal(v.Options)
	if _, e := DecodeClientOptions(b); e != nil || v.Endpoint.Validate() != nil || v.Name != "" && !identity.Label(v.Name, 128) || !canonical(v.PrivateKey.Reveal(), 32) {
		return invalid()
	}
	if _, e := session.NewClient(v.Options.ServerKey, v.PrivateKey.Reveal(), v.Options.PaddingRate); e != nil {
		return invalid()
	}
	return nil
}
func ParseURI(raw string) (URI, error) {
	if len(raw) > maxLink || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return URI{}, invalid()
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "sudoku" && u.Scheme != "tsudoku" || u.User == nil || u.Path != "" || u.Opaque != "" {
		return URI{}, invalid()
	}
	ep, err := ParseServer(u.Host)
	k, ok := u.User.Password()
	if err != nil || !ok {
		return URI{}, invalid()
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return URI{}, invalid()
	}
	o := ClientOptions{ServerKey: u.User.Username(), UDP: "on", Conns: 2}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" || values[0] == "null" {
			return URI{}, invalid()
		}
		val := values[0]
		switch key {
		case "udp", "mode":
			if strings.HasPrefix(val, "\"") {
				if json.Unmarshal([]byte(val), &val) != nil {
					return URI{}, invalid()
				}
			}
			if key == "udp" {
				o.UDP = val
			} else if val != "global" {
				return URI{}, invalid()
			}
		case "padding-rate":
			err = json.Unmarshal([]byte(val), &o.PaddingRate)
		case "low-entropy":
			err = json.Unmarshal([]byte(val), &o.LowEntropy)
		case "conns":
			err = json.Unmarshal([]byte(val), &o.Conns)
			if o.Conns < 1 {
				return URI{}, invalid()
			}
		case "httpht":
			var ht httpConfig
			if decode([]byte(val), &ht) != nil || !ht.Enable && ht.Host != "" {
				return URI{}, invalid()
			}
			if ht.Enable {
				o.HTTPHT = ht.Host
				if ht.Host == "" {
					o.HTTPHT = "http://" + u.Host
				}
			}
		default:
			return URI{}, identity.Err(identity.UnsupportedExport, "unsupported tsudoku link option")
		}
		if err != nil || strings.TrimSpace(val) == "null" {
			return URI{}, invalid()
		}
	}
	v := URI{Name: u.Fragment, Endpoint: ep, Options: o, PrivateKey: secret.New(k)}
	if v.validate() != nil {
		return URI{}, invalid()
	}
	return v, nil
}
func EncodeURI(v URI) (string, error) {
	if v.validate() != nil {
		return "", invalid()
	}
	o := v.Options
	q := url.Values{"mode": {"global"}, "udp": {o.UDP}}
	if o.Conns > 0 && o.Conns != 2 {
		q.Set("conns", strconv.Itoa(o.Conns))
	}
	if o.LowEntropy {
		q.Set("low-entropy", "true")
	}
	if o.PaddingRate != 0 {
		q.Set("padding-rate", strconv.FormatFloat(o.PaddingRate, 'g', -1, 64))
	}
	if o.HTTPHT != "" {
		b, _ := json.Marshal(httpConfig{Enable: true, Host: o.HTTPHT})
		q.Set("httpht", string(b))
	}
	u := url.URL{Scheme: "sudoku", User: url.UserPassword(o.ServerKey, v.PrivateKey.Reveal()), Host: net.JoinHostPort(v.Endpoint.Host, strconv.Itoa(int(v.Endpoint.Port))), RawQuery: q.Encode(), Fragment: v.Name}
	link := u.String()
	if len(link) > maxLink {
		return "", invalid()
	}
	return link, nil
}

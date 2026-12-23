// Package networkruntime compiles canonical routing/DNS/policy into owned artifacts.
package networkruntime

import (
	"net/netip"
	"strings"
	"sync/atomic"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	P "github.com/ike-sh/Splicore/internal/splicore/domain/networkpolicy"
)

type Query struct {
	ServerInbound   identity.ID  `json:"server_inbound,omitempty"`
	EndpointTag     string       `json:"endpoint_tag,omitempty"`
	PeerID          string       `json:"peer_id,omitempty"`
	PeerPublicKey   string       `json:"peer_public_key,omitempty"`
	SniffedProtocol string       `json:"sniffed_protocol,omitempty"`
	SniffedDomain   string       `json:"sniffed_domain,omitempty"`
	Domain          string       `json:"domain,omitempty"`
	IP              netip.Addr   `json:"ip,omitzero"`
	Resolved        []netip.Addr `json:"resolved_ips,omitempty"`
	Port            uint16       `json:"port"`
	Network         string       `json:"network"`
	LocalInbound    identity.ID  `json:"local_inbound,omitempty"`
}

func (q Query) Validate() error {
	if q.ServerInbound != "" && q.ServerInbound.Validate() != nil {
		return identity.Err(identity.Invalid, "invalid server inbound query")
	}
	if (q.EndpointTag == "") != (q.PeerPublicKey == "") || q.PeerID != "" && (q.EndpointTag == "" || !E.ValidPeerID(q.PeerID)) {
		return identity.Err(identity.Invalid, "incomplete endpoint credential metadata")
	}
	if q.EndpointTag != "" {
		if !identity.Label(q.EndpointTag, 64) {
			return E.ErrInvalid
		}
		if _, err := E.DecodeKey(q.PeerPublicKey); err != nil {
			return err
		}
	}
	if q.SniffedProtocol != "" && q.SniffedProtocol != "tls" || q.SniffedDomain != "" && q.SniffedProtocol != "tls" {
		return identity.Err(identity.Invalid, "invalid sniffed route metadata")
	}
	if q.SniffedDomain != "" {
		if _, err := P.Domain(q.SniffedDomain); err != nil {
			return err
		}
	}
	if q.Port == 0 || (q.Network != "tcp" && q.Network != "udp") || q.Domain == "" && !q.IP.IsValid() || len(q.Resolved) > 32 {
		return identity.Err(identity.Invalid, "invalid route query")
	}
	if q.Domain != "" {
		if _, err := P.Domain(q.Domain); err != nil {
			return err
		}
	}
	if q.LocalInbound != "" && q.LocalInbound.Validate() != nil {
		return identity.Err(identity.Invalid, "invalid local inbound query")
	}
	for _, ip := range q.Resolved {
		if !ip.IsValid() {
			return identity.Err(identity.Invalid, "invalid resolved IP")
		}
	}
	return nil
}

type compiledMatch struct {
	serverInbounds                        map[identity.ID]bool
	endpointTags, peerIDs, peerPublicKeys map[string]bool
	sniffedExact                          map[string]bool
	exact                                 map[string]bool
	suffix, keyword                       []string
	cidrs                                 []netip.Prefix
	ports                                 []P.PortRange
	networks                              map[string]bool
	locals                                map[identity.ID]bool
	sets                                  []identity.ID
}
type compiledRule struct {
	id     identity.ID
	match  compiledMatch
	action P.Action
	hits   atomic.Int64
}
type compiledSet struct {
	enabled bool
	rules   []compiledMatch
}
type Matcher struct {
	rules []*compiledRule
	sets  map[identity.ID]compiledSet
	dns   []struct {
		match  compiledMatch
		server identity.ID
	}
}

func compileMatch(m P.RuleMatch) (compiledMatch, error) {
	c := compiledMatch{exact: map[string]bool{}, networks: map[string]bool{}, locals: map[identity.ID]bool{}, ports: append([]P.PortRange(nil), m.Ports...), sets: append([]identity.ID(nil), m.RuleSets...)}
	c.serverInbounds = map[identity.ID]bool{}
	for _, v := range m.ServerInbounds {
		c.serverInbounds[v] = true
	}
	c.endpointTags = map[string]bool{}
	for _, v := range m.EndpointTags {
		c.endpointTags[v] = true
	}
	c.peerIDs = map[string]bool{}
	for _, v := range m.PeerIDs {
		c.peerIDs[v] = true
	}
	c.peerPublicKeys = map[string]bool{}
	for _, v := range m.PeerPublicKeys {
		c.peerPublicKeys[v] = true
	}
	c.sniffedExact = map[string]bool{}
	for _, s := range m.SniffedDomains {
		d, err := P.Domain(s)
		if err != nil {
			return c, err
		}
		c.sniffedExact[d] = true
	}
	for _, s := range m.Domains {
		d, err := P.Domain(s)
		if err != nil {
			return c, err
		}
		c.exact[d] = true
	}
	for _, s := range m.Suffixes {
		d, err := P.Domain(s)
		if err != nil {
			return c, err
		}
		c.suffix = append(c.suffix, d)
	}
	for _, s := range m.Keywords {
		c.keyword = append(c.keyword, strings.ToLower(s))
	}
	for _, s := range m.CIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, identity.Err(identity.Invalid, "invalid CIDR")
		}
		c.cidrs = append(c.cidrs, p)
	}
	for _, n := range m.Networks {
		c.networks[n] = true
	}
	for _, id := range m.LocalInbounds {
		c.locals[id] = true
	}
	return c, nil
}

func Compile(c P.Config) (*Matcher, error) {
	m := &Matcher{sets: map[identity.ID]compiledSet{}}
	for _, r := range c.Route.Rules {
		match, err := compileMatch(r.Match)
		if err != nil {
			return nil, err
		}
		m.rules = append(m.rules, &compiledRule{id: r.ID, match: match, action: r.Action})
	}
	for _, s := range c.RuleSets {
		set := compiledSet{enabled: s.Status == "enabled"}
		for _, r := range s.Rules {
			match, err := compileMatch(r)
			if err != nil {
				return nil, err
			}
			set.rules = append(set.rules, match)
		}
		m.sets[s.ID] = set
	}
	for _, r := range c.DNSRules {
		match, err := compileMatch(r.Match)
		if err != nil {
			return nil, err
		}
		m.dns = append(m.dns, struct {
			match  compiledMatch
			server identity.ID
		}{match, r.Server})
	}
	return m, nil
}

type setResult struct {
	matched bool
	used    []identity.ID
}

func (m *Matcher) matches(c compiledMatch, q Query, depth int, used *[]identity.ID, memo map[identity.ID]setResult) bool {
	if len(c.serverInbounds) > 0 && !c.serverInbounds[q.ServerInbound] {
		return false
	}
	if len(c.endpointTags) > 0 && !c.endpointTags[q.EndpointTag] || len(c.peerPublicKeys) > 0 && !c.peerPublicKeys[q.PeerPublicKey] || len(c.peerIDs) > 0 && !c.peerIDs[q.PeerID] {
		return false
	}
	if depth > 16 {
		return false
	}
	if len(c.sniffedExact) > 0 {
		domain, err := P.Domain(q.SniffedDomain)
		if err != nil || q.SniffedProtocol != "tls" || !c.sniffedExact[domain] {
			return false
		}
	}
	domain := strings.ToLower(strings.TrimSuffix(q.Domain, "."))
	if len(c.exact)+len(c.suffix)+len(c.keyword) > 0 {
		ok := c.exact[domain]
		for _, s := range c.suffix {
			ok = ok || domain == s || strings.HasSuffix(domain, "."+s)
		}
		for _, s := range c.keyword {
			ok = ok || strings.Contains(domain, s)
		}
		if !ok {
			return false
		}
	}
	if len(c.cidrs) > 0 {
		ok := false
		for _, p := range c.cidrs {
			ok = ok || p.Contains(q.IP)
			for _, ip := range q.Resolved {
				ok = ok || p.Contains(ip)
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.ports) > 0 {
		ok := false
		for _, p := range c.ports {
			ok = ok || q.Port >= p.Start && q.Port <= p.End
		}
		if !ok {
			return false
		}
	}
	if len(c.networks) > 0 && !c.networks[q.Network] || len(c.locals) > 0 && !c.locals[q.LocalInbound] {
		return false
	}
	if len(c.sets) > 0 {
		for _, id := range c.sets {
			result, done := memo[id]
			if done {
				if result.matched {
					if used != nil {
						*used = append(*used, result.used...)
					}
					return true
				}
				continue
			}
			s := m.sets[id]
			if !s.enabled {
				continue
			}
			for _, r := range s.rules {
				var nested []identity.ID
				if m.matches(r, q, depth+1, &nested, memo) {
					memo[id] = setResult{true, append([]identity.ID{id}, nested...)}
					if used != nil {
						*used = append(*used, id)
						*used = append(*used, nested...)
					}
					return true
				}
			}
			memo[id] = setResult{}
		}
		return false
	}
	return true
}

type Explanation struct {
	Rule      identity.ID   `json:"matched_rule,omitempty"`
	RuleSets  []identity.ID `json:"rule_sets"`
	Action    P.Action      `json:"action"`
	Group     identity.ID   `json:"policy_group,omitempty"`
	Selected  P.Action      `json:"selected"`
	Available bool          `json:"available"`
}

func (m *Matcher) Match(q Query, fallback P.Action, count bool) Explanation {
	e := Explanation{Action: fallback, RuleSets: []identity.ID{}}
	memo := map[identity.ID]setResult{}
	for _, r := range m.rules {
		if q.ServerInbound != "" && len(r.match.serverInbounds) == 0 {
			continue
		}
		var sets []identity.ID
		if m.matches(r.match, q, 0, &sets, memo) {
			e.Rule = r.id
			e.Action = r.action
			e.RuleSets = append(e.RuleSets, sets...)
			if count {
				r.hits.Add(1)
			}
			break
		}
	}
	return e
}

func (m *Matcher) DNSServer(domain string, fallback identity.ID) identity.ID {
	q := Query{Domain: domain}
	memo := map[identity.ID]setResult{}
	for _, r := range m.dns {
		if m.matches(r.match, q, 0, nil, memo) {
			return r.server
		}
	}
	return fallback
}

type RuleHits struct {
	ID   identity.ID `json:"id"`
	Hits int64       `json:"hits,string"`
}

func (m *Matcher) Hits() []RuleHits {
	out := []RuleHits{}
	for _, r := range m.rules {
		out = append(out, RuleHits{r.id, r.hits.Load()})
	}
	return out
}

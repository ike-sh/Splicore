package cli

import (
	"context"
	"flag"
	"io"
	"strconv"

	"github.com/ike-sh/Splicore/internal/splicore/application"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/transport"
)

func wireGuardCLI(ctx context.Context, args []string, out, errOut io.Writer, deps Dependencies) int {
	if len(args) > 0 && args[0] == "peer" {
		return wireGuardPeerCLI(ctx, args[1:], out, errOut, deps)
	}
	bad := func() int {
		return failure(errOut, identity.Err(identity.Invalid, "invalid WireGuard command arguments"))
	}
	if len(args) == 1 && args[0] == "keygen" {
		private, public, err := application.GenerateWireGuardKeys()
		if err != nil {
			return failure(errOut, err)
		}
		return outputJSON(out, map[string]string{"PrivateKey": private, "PublicKey": public})
	}
	if len(args) == 0 || args[0] == "keygen" {
		return bad()
	}
	fs := flag.NewFlagSet("wireguard", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "bootstrap file")
	file := fs.String("file", "", "WireGuard endpoint JSON")
	tag := fs.String("tag", "", "endpoint tag")
	var change E.EndpointUpdate
	var revision identity.Revision
	if args[0] == "update" || args[0] == "delete" {
		fs.Func("revision", "expected endpoint revision", func(s string) error {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 1 || revision != 0 {
				return E.ErrInvalid
			}
			revision = identity.Revision(n)
			return nil
		})
	}
	if args[0] == "update" {
		optionalInt := func(dst **int) func(string) error {
			return func(s string) error {
				n, err := strconv.Atoi(s)
				if err != nil || *dst != nil {
					return E.ErrInvalid
				}
				*dst = &n
				return nil
			}
		}
		fs.Func("listen-port", "UDP port, 0 for automatic", optionalInt(&change.ListenPort))
		fs.Func("mtu", "tunnel MTU, 0 for default", optionalInt(&change.MTU))
		fs.Func("address", "replacement tunnel CIDR, repeat for multiple addresses", func(s string) error {
			change.Addresses = append(change.Addresses, s)
			return nil
		})
	}
	var confirm string
	if args[0] == "rotate-server" {
		fs.StringVar(&confirm, "confirm-all-peers", "", "repeat endpoint tag to confirm all affected peers")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return bad()
	}
	service, ok := deps.Queries.(application.WireGuardCommands)
	if !ok {
		if *cfg == "" {
			return bad()
		}
		config, err := readConfig(*cfg)
		if err != nil {
			return failure(errOut, err)
		}
		control := transport.UnixClient(config.API.UnixSocket)
		defer control.Close()
		service = control
	}
	var result any
	var err error
	switch args[0] {
	case "update", "delete":
		commands, ok := service.(application.WireGuardLifecycleCommands)
		if !ok || *tag == "" {
			return bad()
		}
		if args[0] == "delete" {
			if *file != "" || revision == 0 {
				return bad()
			}
			err = commands.DeleteWireGuardEndpoint(ctx, *tag, E.EndpointDelete{ExpectedRevision: revision})
			result = map[string]bool{"deleted": err == nil}
			break
		}
		if *file != "" {
			if change.ListenPort != nil || change.MTU != nil || change.Addresses != nil {
				return bad()
			}
			raw, e := networkFile(*file)
			if e != nil {
				return failure(errOut, e)
			}
			defer clear(raw)
			if e = application.StrictClientJSON(raw, &change); e != nil {
				return failure(errOut, e)
			}
		}
		if revision != 0 {
			if change.ExpectedRevision != 0 && change.ExpectedRevision != revision {
				return bad()
			}
			change.ExpectedRevision = revision
		}
		if change.ExpectedRevision < 1 || (change.ListenPort == nil && change.MTU == nil && change.Addresses == nil) {
			return bad()
		}
		result, err = commands.UpdateWireGuardEndpoint(ctx, *tag, change)
	case "rotate-server":
		if *file == "" || *tag == "" || confirm != *tag {
			return bad()
		}
		commands, ok := service.(application.WireGuardServerRotation)
		if !ok {
			return bad()
		}
		raw, e := networkFile(*file)
		if e != nil {
			return failure(errOut, e)
		}
		defer clear(raw)
		var change E.ServerRotation
		if e = application.StrictClientJSON(raw, &change); e != nil {
			return failure(errOut, e)
		}
		if change.ConfirmAllPeers != "" {
			return bad()
		}
		change.ConfirmAllPeers = confirm
		result, err = commands.RotateWireGuardServerKey(ctx, *tag, change)
	case "validate", "create", "replace":
		if *file == "" || *tag != "" {
			return bad()
		}
		var raw []byte
		raw, err = networkFile(*file)
		var config E.WireGuard
		if err == nil {
			err = application.StrictClientJSON(raw, &config)
		}
		if err == nil {
			switch args[0] {
			case "validate":
				err = service.ValidateWireGuardEndpoint(ctx, config)
				result = map[string]bool{"valid": err == nil}
			case "replace":
				result, err = service.ReplaceWireGuardEndpoint(ctx, config)
			default:
				result, err = service.CreateWireGuardEndpoint(ctx, config)
			}
		}
	case "list":
		if *tag != "" || *file != "" {
			return bad()
		}
		result, err = service.WireGuardEndpoints(ctx)
	case "status", "start", "close":
		if *tag == "" || *file != "" {
			return bad()
		}
		switch args[0] {
		case "status":
			result, err = service.WireGuardEndpointStatus(ctx, *tag)
		case "start":
			result, err = service.StartWireGuardEndpoint(ctx, *tag)
		case "close":
			result, err = service.CloseWireGuardEndpoint(ctx, *tag)
		}
	default:
		return bad()
	}
	if err != nil {
		return failure(errOut, err)
	}
	return outputJSON(out, result)
}

func wireGuardPeerCLI(ctx context.Context, args []string, out, errOut io.Writer, deps Dependencies) int {
	bad := func() int { return failure(errOut, identity.Err(identity.Invalid, "invalid WireGuard peer arguments")) }
	if len(args) == 0 {
		return bad()
	}
	fs := flag.NewFlagSet("wireguard peer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "bootstrap file")
	file := fs.String("file", "", "peer JSON")
	tag := fs.String("tag", "", "endpoint tag")
	id := fs.String("id", "", "peer ID")
	rev := fs.Int64("revision", 0, "expected endpoint revision")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *tag == "" || *rev < 0 {
		return bad()
	}
	action := args[0]
	read := false
	switch action {
	case "get", "status", "list":
		read = true
	case "add", "update", "rotate":
	case "enable", "disable", "remove":
	default:
		return bad()
	}
	if (*id == "") != (action == "list" || action == "add") || *id != "" && !E.ValidPeerID(*id) {
		return bad()
	}
	if (*file != "") != (action == "add" || action == "update" || action == "rotate") || read && *rev != 0 {
		return bad()
	}
	service, ok := deps.Queries.(application.WireGuardCommands)
	if !ok {
		if *cfg == "" {
			return bad()
		}
		config, err := readConfig(*cfg)
		if err != nil {
			return failure(errOut, err)
		}
		control := transport.UnixClient(config.API.UnixSocket)
		defer control.Close()
		service = control
	}
	if read {
		status, err := service.WireGuardEndpointStatus(ctx, *tag)
		if err != nil {
			return failure(errOut, err)
		}
		view, err := status.PeerView(*id)
		if err != nil {
			return failure(errOut, err)
		}
		return outputJSON(out, view)
	}
	commands, ok := service.(application.WireGuardPeerCommands)
	if !ok {
		return failure(errOut, identity.Err(identity.NotImplemented, "WireGuard peer management unavailable"))
	}
	var change E.PeerChange
	if *file != "" {
		raw, err := networkFile(*file)
		if err != nil {
			return failure(errOut, err)
		}
		defer clear(raw)
		if err = application.StrictClientJSON(raw, &change); err != nil {
			return failure(errOut, err)
		}
	}
	if *rev != 0 {
		if change.ExpectedRevision != 0 && change.ExpectedRevision != identity.Revision(*rev) {
			return bad()
		}
		change.ExpectedRevision = identity.Revision(*rev)
	}
	status, err := commands.ChangeWireGuardPeer(ctx, *tag, action, *id, change)
	if err != nil {
		return failure(errOut, err)
	}
	return outputJSON(out, status)
}

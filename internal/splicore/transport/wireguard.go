package transport

import (
	"context"
	"encoding/json"
	"net/url"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/wireguardendpoint"
)

const wireGuardPath = "/api/v1/wireguard/endpoints"

func (c *Client) ValidateWireGuardEndpoint(ctx context.Context, config E.WireGuard) error {
	b, err := E.EncodeWireGuardInput(config)
	if err != nil {
		return err
	}
	var out any
	return c.post(ctx, wireGuardPath+"/validate", b, &out)
}

func (c *Client) CreateWireGuardEndpoint(ctx context.Context, config E.WireGuard) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	b, err := E.EncodeWireGuardInput(config)
	if err == nil {
		err = c.post(ctx, wireGuardPath, b, &out)
	}
	return out, err
}

func (c *Client) StartWireGuardEndpoint(ctx context.Context, tag string) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	err := c.post(ctx, wireGuardPath+"/"+url.PathEscape(tag)+"/start", json.RawMessage(`{}`), &out)
	return out, err
}

func (c *Client) CloseWireGuardEndpoint(ctx context.Context, tag string) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	err := c.post(ctx, wireGuardPath+"/"+url.PathEscape(tag)+"/close", json.RawMessage(`{}`), &out)
	return out, err
}

func (c *Client) UpdateWireGuardEndpoint(ctx context.Context, tag string, change E.EndpointUpdate) (wireguardendpoint.Status, error) {
	var status wireguardendpoint.Status
	raw, err := json.Marshal(change)
	if err == nil {
		err = c.post(ctx, wireGuardPath+"/"+url.PathEscape(tag)+"/update", raw, &status)
	}
	return status, err
}

func (c *Client) DeleteWireGuardEndpoint(ctx context.Context, tag string, req E.EndpointDelete) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	var result struct {
		Deleted bool `json:"deleted"`
	}
	if err = c.post(ctx, wireGuardPath+"/"+url.PathEscape(tag)+"/delete", raw, &result); err != nil {
		return err
	}
	if !result.Deleted {
		return E.ErrInvalid
	}
	return nil
}

func (c *Client) WireGuardEndpointStatus(ctx context.Context, tag string) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	err := c.get(ctx, wireGuardPath+"/"+url.PathEscape(tag), &out)
	return out, err
}

func (c *Client) WireGuardEndpoints(ctx context.Context) ([]wireguardendpoint.Status, error) {
	var out []wireguardendpoint.Status
	err := c.get(ctx, wireGuardPath, &out)
	return out, err
}

func (c *Client) ReplaceWireGuardEndpoint(ctx context.Context, config E.WireGuard) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	b, err := E.EncodeWireGuardInput(config)
	if err == nil {
		err = c.post(ctx, wireGuardPath+"/"+url.PathEscape(config.Tag)+"/replace", b, &out)
	}
	return out, err
}

func (c *Client) ChangeWireGuardPeer(ctx context.Context, tag, action, id string, change E.PeerChange) (wireguardendpoint.Status, error) {
	var out wireguardendpoint.Status
	path := wireGuardPath + "/" + url.PathEscape(tag) + "/peers"
	switch action {
	case "add":
		if id != "" {
			return out, E.ErrInvalid
		}
	case "update", "remove", "enable", "disable", "rotate":
		if !E.ValidPeerID(id) {
			return out, E.ErrInvalid
		}
		path += "/" + id + "/" + action
	default:
		return out, E.ErrInvalid
	}
	raw, err := json.Marshal(change)
	if err != nil {
		return out, err
	}
	if change.PreSharedKey != nil {
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			return out, err
		}
		fields["pre_shared_key"], err = json.Marshal(E.EncodeKey(change.PreSharedKey.Reveal()))
		if err != nil {
			return out, err
		}
		raw, err = json.Marshal(fields)
		if err != nil {
			return out, err
		}
	}
	defer clear(raw)
	err = c.post(ctx, path, json.RawMessage(raw), &out)
	return out, err
}

func (c *Client) RotateWireGuardServerKey(ctx context.Context, tag string, req E.ServerRotation) (wireguardendpoint.Status, error) {
	var status wireguardendpoint.Status
	raw, err := json.Marshal(struct {
		E.ServerRotation
		Key string `json:"private_key"`
	}{req, E.EncodeKey(req.PrivateKey.Reveal())})
	if err != nil {
		return status, err
	}
	defer clear(raw)
	err = c.post(ctx, wireGuardPath+"/"+url.PathEscape(tag)+"/rotate-server", raw, &status)
	return status, err
}

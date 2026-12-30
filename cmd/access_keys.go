package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/urfave/cli"
	"time"
)

var KeysCommand = cli.Command{Name: "keys", Usage: "Local Access Key administration; issuance is the ONLY plaintext output", Subcommands: []cli.Command{
	{Name: "issue", Flags: keyFlags(), Action: func(c *cli.Context) error { return changeKey(c, "issue") }},
	{Name: "rotate", Flags: keyFlags(), Action: func(c *cli.Context) error { return changeKey(c, "rotate") }},
	{Name: "revoke", Flags: []cli.Flag{cli.StringFlag{Name: "file"}, cli.StringFlag{Name: "id"}}, Action: func(c *cli.Context) error {
		if c.String("id") == "" {
			return access.ErrCredential
		}
		_, _, e := access.EditKeys(c.String("file"), "", "", c.String("id"), time.Time{})
		return e
	}},
	{Name: "list", Flags: []cli.Flag{cli.StringFlag{Name: "file"}}, Action: func(c *cli.Context) error {
		f, e := access.ReadKeys(c.String("file"))
		if e != nil {
			return e
		}
		out := []access.KeyInfo{}
		for _, r := range f.Keys {
			out = append(out, r.KeyInfo)
		}
		return json.NewEncoder(c.App.Writer).Encode(out)
	}},
}}

func keyFlags() []cli.Flag {
	return []cli.Flag{cli.StringFlag{Name: "file"}, cli.StringFlag{Name: "participants"}, cli.StringFlag{Name: "participant"}, cli.StringFlag{Name: "id"}, cli.StringFlag{Name: "expires"}}
}
func changeKey(c *cli.Context, kind string) error {
	r, e := access.ReadRegistry(c.String("participants"))
	if e != nil || r.Transport != access.TransportGateway {
		return access.ErrCredential
	}
	participant := c.String("participant")
	rotate := ""
	if kind == "rotate" {
		rotate = c.String("id")
		f, e := access.ReadKeys(c.String("file"))
		if e != nil || rotate == "" {
			return access.ErrCredential
		}
		for _, k := range f.Keys {
			if k.ID == rotate {
				if participant != "" && participant != k.Participant {
					return access.ErrCredential
				}
				participant = k.Participant
			}
		}
	}
	found := false
	for _, p := range r.Participants {
		if p.Participant == participant && !p.Revoked {
			found = true
		}
	}
	if !found {
		return errors.New("active enrolled participant required")
	}
	var expires time.Time
	if c.String("expires") != "" {
		expires, e = time.Parse(time.RFC3339, c.String("expires"))
		if e != nil {
			return errors.New("expiry must be RFC3339 UTC")
		}
		expires = expires.UTC()
	}
	token, _, e := access.EditKeys(c.String("file"), participant, rotate, "", expires)
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(c.App.Writer, token)
	return e
}

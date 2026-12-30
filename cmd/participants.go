package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/urfave/cli"
)

const directTransport = access.TransportDirect

type participantConfig = access.Registry

var ParticipantsCommand = cli.Command{Name: "participants", Usage: "Offline enrollment configuration; never creates credentials or contacts GOG", Subcommands: []cli.Command{
	{Name: "id", Flags: []cli.Flag{cli.StringFlag{Name: "gogUserId"}}, Action: func(ctx *cli.Context) error {
		id, err := access.ConvertProfileID(ctx.String("gogUserId"))
		if err != nil {
			return err
		}
		return json.NewEncoder(ctx.App.Writer).Encode(id)
	}},
	{Name: "add", Flags: []cli.Flag{cli.StringFlag{Name: "file"}, cli.StringFlag{Name: "transport"}, cli.StringFlag{Name: "participant"}, cli.StringFlag{Name: "vpnIP"}, cli.StringFlag{Name: "gogUserId"}, cli.StringFlag{Name: "expectedWireId"}, cli.StringFlag{Name: "idSource", Value: access.ProfileUserSource}}, Action: addParticipant},
	{Name: "list", Flags: []cli.Flag{cli.StringFlag{Name: "file"}}, Action: func(ctx *cli.Context) error {
		cfg, err := readParticipantConfig(ctx.String("file"), false)
		if err != nil {
			return err
		}
		return json.NewEncoder(ctx.App.Writer).Encode(cfg)
	}},
	{Name: "revoke", Flags: []cli.Flag{cli.StringFlag{Name: "file"}, cli.StringFlag{Name: "participant"}}, Action: revokeParticipant},
}}

func readParticipantConfig(path string, missingOK bool) (participantConfig, error) {
	cfg := participantConfig{Schema: 1, Transport: directTransport, Participants: []access.Enrollment{}}
	if strings.TrimSpace(path) == "" {
		return cfg, errors.New("participant file required")
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) && missingOK {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, access.MaxEnrollmentFileBytes+1))
	if err != nil || len(b) > access.MaxEnrollmentFileBytes {
		return cfg, errors.New("participant configuration exceeds limit")
	}
	cfg = participantConfig{}
	decoder := json.NewDecoder(strings.NewReader(string(b)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(interface{})) != io.EOF {
		return cfg, errors.New("invalid participant configuration")
	}
	return cfg, cfg.Validate()
}

// Mutations are offline, serialized and atomically published. Running servers
// intentionally do not hot-reload this file; stop and revoke the peer first.
func editParticipantConfig(path string, create bool, edit func(*participantConfig) error) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("participant file required")
	}
	lock, err := os.OpenFile(path+".edit-lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(lock.Name()) // Only this newly created reservation.
	if err = lock.Close(); err != nil {
		return err
	}
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return errors.New("regular configuration file required")
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	cfg, err := readParticipantConfig(path, create)
	if err != nil {
		return err
	}
	if err = edit(&cfg); err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil || len(b)+1 > access.MaxEnrollmentFileBytes {
		return errors.New("configuration cannot be encoded within limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".participants-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func addParticipant(ctx *cli.Context) error {
	e := access.Enrollment{Participant: ctx.String("participant"), VPNIP: ctx.String("vpnIP"), GalaxyUser: strings.ToUpper(ctx.String("expectedWireId")), GOGUserID: ctx.String("gogUserId"), IDSource: ctx.String("idSource")}
	if err := access.ValidateProfileBinding(e.IDSource, e.GOGUserID, e.GalaxyUser); err != nil {
		return err
	}
	return editParticipantConfig(ctx.String("file"), true, func(cfg *participantConfig) error {
		if t := ctx.String("transport"); t != "" {
			if len(cfg.Participants) > 0 && cfg.Transport != t {
				return errors.New("transport cannot change in place")
			}
			cfg.Transport = t
		}
		cfg.Participants = append(cfg.Participants, e)
		return nil
	})
}
func revokeParticipant(ctx *cli.Context) error {
	return editParticipantConfig(ctx.String("file"), false, func(cfg *participantConfig) error {
		for i := range cfg.Participants {
			if cfg.Participants[i].Participant == ctx.String("participant") {
				cfg.Participants[i].Revoked = true
				return nil
			}
		}
		return access.ErrUnknown
	})
}

package network

import (
	"errors"
	"strconv"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
)

// Closed and trial modes synthesize an empty reply. Community projects only the sender slot.
func (s *Server) emptyUnknownArea(target uint64) bool {
	d, ok := s.config.Identity.(*access.Directory)
	return s.config.EmptyUnknownUserAreas && s.config.GatewayOnly && ok &&
		target>>56 == 2 && target&((uint64(1)<<56)-1) != 0 && d.TargetState(target) == access.TargetUnknown
}
func (s *Server) areaWriteOperation(target uint64) access.Operation {
	if s.config.Mode == access.Community && s.emptyUnknownArea(target) {
		return access.QueueArea
	}
	return access.WriteArea
}
func (s *Server) authorizeAreaRead(client *ClientConn, target uint64) error {
	if s.emptyUnknownArea(target) {
		if s.config.Mode == access.Experimental {
			return s.authorize(client, rewardtest.ReadEmptyArea, target)
		}
		return s.config.Identity.Validate(s.ctx, client.participant)
	}
	return s.authorize(client, access.ReadArea, target)
}
func authorizationReason(err error) string {
	switch {
	case errors.Is(err, access.ErrInvalidTarget):
		return "invalid_target"
	case errors.Is(err, access.ErrUnknownTarget):
		return "unknown_target"
	case errors.Is(err, access.ErrTargetRevoked):
		return "target_revoked"
	case errors.Is(err, access.ErrClaimMismatch):
		return "identity_mismatch"
	case errors.Is(err, access.ErrRevoked):
		return "revoked_credentials"
	case errors.Is(err, access.ErrCredential):
		return "credential_invalid_or_revoked"
	case errors.Is(err, access.ErrUnknown):
		return "identity_unavailable"
	case errors.Is(err, access.ErrOperationDenied):
		return "unauthorized_operation"
	default:
		return "policy_refused"
	}
}
func (s *Server) diagnosticAuthorization(client *ClientConn, packet Packet) {
	op, target := "unsupported", uint64(0)
	var text string
	switch p := packet.(type) {
	case *TusUserAreaReadRequestHeader:
		op, text = "read", p.User
	case *TusUserAreaWriteRequestHeader:
		op, text = "write", p.User
	case *TusCommonAreaAcquisitionRequest:
		op = "common_read"
	case *TusCommonAreaSettingsRequest, *TusCommonAreaAddRequest:
		op = "common_write"
	case *DisconnectionRequest:
		op = "disconnect"
	}
	state := "not_applicable"
	if op == "read" || op == "write" {
		var err error
		target, err = strconv.ParseUint(text, 16, 64)
		state = "invalid"
		if err == nil {
			state = "unclassified"
			if d, ok := s.config.Identity.(*access.Directory); ok {
				state = d.TargetState(target)
			}
		}
	}
	client.diag.authorization(op, target, state)
	if s.config.Mode == access.Community && (op == "read" || op == "write") {
		relation := "other_area"
		if target == client.participant.GalaxyUserID {
			relation = "own_area"
		}
		client.diag.event("native_"+op+"_header", relation)
	}
}

func (s *Server) authorize(client *ClientConn, op access.Operation, target uint64) error {
	if s.config.Mode != access.Community && s.config.Mode != access.Closed && s.config.Mode != access.Experimental {
		return nil
	}
	if err := s.config.Identity.Validate(s.ctx, client.participant); err != nil {
		return err
	}
	return s.config.AccessPolicy.Authorize(s.ctx, client.participant, op, target)
}

func (s *Server) authorizeRequest(client *ClientConn, packet Packet) (err error) {
	defer func() {
		if err != nil && s.config.Trial != nil {
			_ = s.config.Trial.Stop("unexpected_or_unauthorized_request")
		}
	}()
	if s.config.Mode != access.Community && s.config.Mode != access.Closed && s.config.Mode != access.Experimental {
		return nil
	}
	switch p := packet.(type) {
	case *TusUserAreaReadRequestHeader:
		target, err := strconv.ParseUint(p.User, 16, 64)
		if err != nil {
			return access.ErrInvalidTarget
		}
		return s.authorizeAreaRead(client, target)
	case *TusUserAreaWriteRequestHeader:
		target, err := strconv.ParseUint(p.User, 16, 64)
		if err != nil {
			return access.ErrInvalidTarget
		}
		return s.authorize(client, s.areaWriteOperation(target), target)
	case *TusCommonAreaAcquisitionRequest:
		return s.authorize(client, access.ReadCommon, 0)
	case *TusCommonAreaSettingsRequest, *TusCommonAreaAddRequest:
		return s.authorize(client, access.WriteCommon, 0)
	case *DisconnectionRequest:
		return s.authorize(client, access.Disconnect, 0)
	default:
		return access.ErrOperationDenied
	}
}

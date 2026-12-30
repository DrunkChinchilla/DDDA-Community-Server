package network

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
)

type Server struct {
	observations sync.Map // enrolled actor -> bounded read history
	config       ServerConfig
	database     game.Database
	mutex        sync.Mutex
	listener     net.Listener
	connections  map[int64]net.Conn
	connID       int64
	nativeStarts int64
	closed       bool
	workers      sync.WaitGroup
	shutdownOnce sync.Once
	drained      chan struct{}
	shutdownErr  error
	ctx          context.Context
	cancel       context.CancelFunc
}

type ServerConfig struct {
	Port                  int
	CertFile              string
	KeyFile               string
	MaxConnections        int
	HandshakeTimeout      time.Duration
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	IdleTimeout           time.Duration
	UserAreaTimeout       time.Duration
	Diagnostics           *DiagnosticRecorder // Optional; no storage policy is attached.
	Mode                  access.Mode
	BindAddress           string
	Identity              access.IdentityProvider
	AccessPolicy          access.Policy
	VPNInterface          string
	VPNVerified           bool
	Trial                 *rewardtest.Controller
	GatewayOnly           bool
	EmptyUnknownUserAreas bool // Community uses sender-only queues. Closed and trial return synthetic empties.
	tlsConfig             *tls.Config
}

func (cfg ServerConfig) withDefaults() (ServerConfig, error) {
	if cfg.Mode == access.Community {
		d, ok := cfg.Identity.(*access.Directory)
		p, valid := cfg.AccessPolicy.(access.CommunityPolicy)
		if !cfg.GatewayOnly || !ok || d == nil || !d.IsGateway() || !valid || p.Directory != d {
			return cfg, errors.New("community requires authenticated gateway policy")
		}
	}
	if cfg.EmptyUnknownUserAreas {
		d, ok := cfg.Identity.(*access.Directory)
		p, policyOK := cfg.AccessPolicy.(access.ReadOnlyGroupPolicy)
		closed := cfg.Mode == access.Closed && policyOK && p.Directory == d
		trial := cfg.Mode == access.Experimental && cfg.Trial != nil && cfg.AccessPolicy == cfg.Trial &&
			cfg.Trial.Directory == d && cfg.Trial.Plan.ApprovalMode() == rewardtest.Automatic
		if !cfg.GatewayOnly || !ok || d == nil || !d.IsGateway() || (!closed && !trial && cfg.Mode != access.Community) {
			return cfg, errors.New("empty unknown reads require a closed or automatic credential gateway")
		}
	}
	if cfg.GatewayOnly {
		d, ok := cfg.Identity.(*access.Directory)
		if !ok || !d.IsGateway() || (cfg.Mode != access.Community && cfg.Mode != access.Closed && cfg.Mode != access.Experimental) {
			return cfg, errors.New("gateway requires credential-bound closed/experimental identity")
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = access.Local
	}
	if cfg.BindAddress == "" {
		cfg.BindAddress = "127.0.0.1"
	}
	if err := access.ValidateBind(cfg.Mode, cfg.BindAddress); err != nil {
		return cfg, err
	}
	if cfg.Mode == access.Community || cfg.Mode == access.Closed || cfg.Mode == access.Experimental {
		if cfg.Identity == nil || cfg.AccessPolicy == nil {
			return cfg, errors.New("closed mode requires identity and access policy")
		}
		if err := access.ValidateVPNInterface(cfg.BindAddress, cfg.VPNInterface, cfg.VPNVerified); !cfg.GatewayOnly && err != nil {
			return cfg, err
		}
		if cfg.Mode == access.Experimental && cfg.Trial == nil {
			return cfg, errors.New("experimental mode requires a review controller")
		}
		if cfg.Mode == access.Experimental && cfg.AccessPolicy != cfg.Trial {
			return cfg, errors.New("experimental controller must own the configured policy")
		}
	} else if cfg.Identity != nil || cfg.AccessPolicy != nil {
		return cfg, errors.New("identity provider requires explicit closed mode")
	}
	if cfg.Mode != access.Experimental && cfg.Trial != nil {
		return cfg, errors.New("trial cannot weaken another mode")
	}
	if cfg.Port < 0 || cfg.Port > 65535 || cfg.MaxConnections < 0 {
		return cfg, errors.New("invalid server limit or port")
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 64
	}
	for _, setting := range []struct {
		value    *time.Duration
		fallback time.Duration
	}{
		{&cfg.HandshakeTimeout, 30 * time.Second}, {&cfg.ReadTimeout, 2 * time.Minute},
		{&cfg.WriteTimeout, 2 * time.Minute}, {&cfg.IdleTimeout, 10 * time.Minute},
		{&cfg.UserAreaTimeout, 5 * time.Minute},
	} {
		if *setting.value < 0 {
			return cfg, errors.New("negative server timeout")
		}
		if *setting.value == 0 {
			*setting.value = setting.fallback
		}
	}
	return cfg, nil
}

func NewServer(cfg ServerConfig, database game.Database) (*Server, error) {
	var err error
	if cfg.Mode == access.Community {
		if _, ok := database.(db.CommunityStore); !ok {
			return nil, errors.New("community storage required")
		}
	}
	cfg, err = cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	cfg.tlsConfig = &tls.Config{
		Certificates: []tls.Certificate{
			cert,
		},
		MaxVersion: tls.VersionTLS12,
		MinVersion: tls.VersionTLS12,
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &Server{
		config:      cfg,
		database:    database,
		connections: make(map[int64]net.Conn),
		ctx:         ctx, cancel: cancel, drained: make(chan struct{}),
	}, nil
}

func (s *Server) ListenAndServe() error {
	tlsListener, err := s.Bind()
	if err != nil {
		return err
	}

	return s.serve(tlsListener)
}

func (s *Server) Bind() (net.Listener, error) {
	if s.config.GatewayOnly {
		return nil, errors.New("raw backend listener disabled")
	}
	s.mutex.Lock()
	closed := s.closed
	s.mutex.Unlock()
	if closed {
		return nil, errors.New("server closed")
	}
	return tls.Listen("tcp", net.JoinHostPort(s.config.BindAddress, strconv.Itoa(s.config.Port)), s.config.tlsConfig)
}
func (s *Server) Serve(listener net.Listener) error { return s.serve(listener) }

func (s *Server) serve(listener net.Listener) error {
	if s.config.GatewayOnly {
		if listener != nil {
			listener.Close()
		}
		return errors.New("raw backend listener disabled")
	}
	if listener == nil {
		return errors.New("listener required")
	}
	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil || !net.ParseIP(host).Equal(net.ParseIP(s.config.BindAddress)) {
		listener.Close()
		return errors.New("listener does not match configured bind")
	}
	s.mutex.Lock()
	if s.closed || s.listener != nil {
		s.mutex.Unlock()
		listener.Close()
		return errors.New("server already started or closed")
	}
	s.listener = listener
	s.mutex.Unlock()

	for {
		conn, err := listener.Accept()
		if err != nil {
			s.mutex.Lock()
			closed := s.closed
			s.mutex.Unlock()
			if closed {
				return nil
			}
			return err
		}
		// Admission is synchronous: handshakes and queued goroutines count too.
		s.mutex.Lock()
		if s.closed || len(s.connections) >= s.config.MaxConnections {
			s.mutex.Unlock()
			conn.Close()
			continue
		}
		id := atomic.AddInt64(&s.connID, 1)
		s.connections[id] = conn
		s.workers.Add(1)
		s.mutex.Unlock()
		go s.handleConnection(conn, id)
	}
}

func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("shutdown context required")
	}
	s.shutdownOnce.Do(func() {
		s.mutex.Lock()
		s.closed = true
		listener := s.listener
		connections := make([]net.Conn, 0, len(s.connections))
		for _, conn := range s.connections {
			connections = append(connections, conn)
		}
		s.mutex.Unlock()
		s.cancel()
		go func() {
			if listener != nil {
				err := listener.Close()
				if err != nil && !errors.Is(err, net.ErrClosed) {
					s.shutdownErr = err
				}
			}
			for _, conn := range connections {
				_ = conn.SetDeadline(time.Now())
				_ = conn.Close()
			}
			s.workers.Wait()
			if s.config.Trial != nil {
				if err := s.config.Trial.Stop("server_shutdown"); err != nil && s.shutdownErr == nil {
					s.shutdownErr = err
				}
			}
			close(s.drained)
		}()
	})
	select {
	case <-s.drained:
		return s.shutdownErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handleConnection(conn net.Conn, connID int64) {
	trace := s.startConnectionDiagnostics(connID)
	reason := "connection_closed"
	defer s.workers.Done()
	defer func() {
		// Do not log the panic value or stack: either may contain auth data.
		if recover() != nil {
			reason = "panic_contained"
			printf("[%d] connection panic contained", connID)
		}
		if c, ok := conn.(*boundNativeConn); ok {
			select {
			case <-c.session.Done():
				reason = "revoked_credentials"
			default:
			}
		}
		conn.Close()
		trace.closed(reason)
		s.mutex.Lock()
		delete(s.connections, connID)
		s.mutex.Unlock()
	}()

	printf("[%d] connecting\n", connID)
	tlsConn, ok := conn.(*tls.Conn)
	var bound *access.KeySession
	if c, isBound := conn.(*boundNativeConn); isBound && s.config.GatewayOnly {
		tlsConn, ok, bound = c.Conn, true, c.session
	}
	if s.config.GatewayOnly && bound == nil {
		return
	}
	atomic.AddInt64(&s.nativeStarts, 1)
	if !ok {
		reason = "unsupported_transport"
		printf("[%d] no TLS connection", connID)
		return
	}
	if err := tlsConn.SetDeadline(time.Now().Add(s.config.HandshakeTimeout)); err != nil {
		reason = "deadline_setup_failed"
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		reason = "tls_handshake_failed"
		printf("[%d] TLS handshake failed (%T)", connID, err)
		return
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		reason = "deadline_setup_failed"
		return
	}
	client := NewClientConn(tlsConn, connID, true)
	client.diag = trace
	client.setTimeouts(s.config)
	authContext, cancelAuth := context.WithTimeout(s.ctx, s.config.HandshakeTimeout)
	var verify func(access.Evidence) (access.Participant, error)
	if s.config.Mode == access.Community || s.config.Mode == access.Closed || s.config.Mode == access.Experimental {
		verify = func(e access.Evidence) (access.Participant, error) {
			if bound != nil {
				return bound.Bind(authContext, e.ClaimedUser)
			}
			e.RemoteAddr = conn.RemoteAddr()
			return s.config.Identity.Authenticate(authContext, e)
		}
	}
	// This total handshake deadline includes the application auth dialogue.
	client.startTransfer(s.config.HandshakeTimeout)
	client, err := authenticateClientIdentity(client, verify)
	cancelAuth()
	if err != nil {
		reason = "auth_dialogue_failed"
		if errors.Is(err, access.ErrClaimMismatch) || errors.Is(err, access.ErrRevoked) || errors.Is(err, access.ErrCredential) || errors.Is(err, access.ErrUnknown) {
			reason = authorizationReason(err)
			trace.reject(reason, err)
		}
		if s.config.Trial != nil {
			_ = s.config.Trial.Stop("authentication_failure")
		}
		printf("[%d] auth failed (%T)\n", connID, err)
		return
	}
	client.finishTransfer()
	operationCtx, cancelOperation := context.WithCancel(s.ctx)
	defer cancelOperation()
	client.operationContext = access.WithParticipant(operationCtx, client.participant)
	if bound != nil {
		client.diag.event("credential_bound_game_identity", "access_key_possession_not_gog_verification")
	}
	if s.config.Mode == access.Community || s.config.Mode == access.Closed || s.config.Mode == access.Experimental {
		connectionDone := make(chan struct{})
		defer close(connectionDone)
		go func() {
			select {
			case <-client.participant.Done():
				cancelOperation()
				_ = conn.SetDeadline(time.Now())
				_ = conn.Close()
			case <-connectionDone:
			}
		}()
	}

	printf("%v connected\n", client)

	err = s.handleClient(client)
	if err != nil {
		reason = diagnosticReason(err)
		printf("%v failed to handle request (%T)\n", client, err)
	}
	if err == nil {
		reason = "peer_disconnected"
	}

	printf("%v disconnected\n", client)
}

func authenticate(conn *tls.Conn, connID int64) (*ClientConn, error) {
	return authenticateClient(NewClientConn(conn, connID, true))
}

func authenticateClient(client *ClientConn) (*ClientConn, error) {
	return authenticateClientIdentity(client, nil)
}

func authenticateClientIdentity(client *ClientConn, verify func(access.Evidence) (access.Participant, error)) (*ClientConn, error) {
	var err error
	var response Packet

	err = client.Send(&FastDataRequest{})
	if err != nil {
		return nil, err
	}
	response, err = client.Recv()
	if err != nil {
		return nil, err
	}
	fastDataResponse, ok := response.(*FastDataResponse)
	if !ok {
		return nil, NewPacketTypeError(fastDataResponse, response)
	}

	client.User = fastDataResponse.User
	client.diag.participant(client.User)

	err = client.Send(&ConnectionSummaryNotification{Success: true, Unknown: 10})
	if err != nil {
		return nil, err
	}

	response, err = client.Recv()
	if err != nil {
		return nil, err
	}
	authenticationInformationRequestHeader, ok := response.(*AuthenticationInformationRequestHeader)
	if !ok {
		return nil, NewPacketTypeError(authenticationInformationRequestHeader, response)
	}
	if authenticationInformationRequestHeader.DataLength > 65535 {
		return nil, errors.New("auth declaration exceeds limit")
	}
	err = client.Send(&AuthenticationInformationResponseHeader{ChunkLength: 256})
	if err != nil {
		return nil, err
	}

	response, err = client.Recv()
	if err != nil {
		return nil, err
	}
	authenticationInformationRequestData, ok := response.(*AuthenticationInformationRequestData)
	if !ok {
		return nil, NewPacketTypeError(authenticationInformationRequestData, response)
	}
	err = client.Send(&AuthenticationInformationResponseData{DataChunkReferencePacket{ChunkLength: uint16(len(authenticationInformationRequestData.ChunkData))}})
	if err != nil {
		return nil, err
	}

	response, err = client.Recv()
	if err != nil {
		return nil, err
	}
	authenticationInformationRequestFooter, ok := response.(*AuthenticationInformationRequestFooter)
	_ = authenticationInformationRequestFooter
	if !ok {
		return nil, NewPacketTypeError(authenticationInformationRequestFooter, response)
	}
	if verify != nil {
		participant, err := verify(access.Evidence{ClaimedUser: client.User, Proof: authenticationInformationRequestData.ChunkData, ProofOffset: authenticationInformationRequestData.ChunkOffset, DeclaredLength: authenticationInformationRequestHeader.DataLength, AuthKind: authenticationInformationRequestHeader.Unknown})
		if err != nil {
			_ = client.Send(&AuthenticationInformationResponseFooter{BooleanPacket{Value: false}})
			return nil, err
		}
		client.participant = participant
	}
	err = client.Send(&AuthenticationInformationResponseFooter{BooleanPacket{Value: true}})
	if err != nil {
		return nil, err
	}

	return client, nil
}

func (s *Server) handleClient(client *ClientConn) (err error) {
	// Prefer this stream's own observations. Pin at header so a later
	// concurrent read cannot refresh an already in-flight stale write.
	var localReads readHistory
	defer func() {
		if err != nil && !errors.Is(err, io.EOF) && s.config.Trial != nil {
			_ = s.config.Trial.Stop("protocol_or_operation_failed")
		}
	}()
	// TODO: Return an error packet to the client in case of errors

	for {
		// TODO: Send an onlineCheckRequest if no request was sent after 60s
		//       Disconnect the client if no onlineCheckResponse gets received after 30s

		request, err := client.Recv()
		if err != nil {
			return err
		}
		s.diagnosticAuthorization(client, request)
		if err := s.authorizeRequest(client, request); err != nil {
			return client.diag.reject(authorizationReason(err), err)
		}

		switch request := request.(type) {
		case *TusCommonAreaAcquisitionRequest:
			dragon, err := s.database.GetOnlineUrDragon()
			if err != nil {
				return err
			}

			dragonProps, err := dragon.PropertiesFiltered(request.PropertyIndices)
			if err != nil {
				return err
			}

			err = client.Send(&TusCommonAreaAcquisitionResponse{PropertyPacket{Properties: dragonToNetworkProperties(dragonProps)}})
			if err != nil {
				return err
			}
		case *TusCommonAreaAddRequest:
			dragon, err := s.database.GetOnlineUrDragon()
			if err != nil {
				return err
			}

			dragonProps, err := dragon.AddProperties(networkToDragonProperties(request.Properties))
			if err != nil {
				return err
			}

			err = s.database.PutOnlineUrDragon(dragon)
			if err != nil {
				return err
			}

			err = client.Send(&TusCommonAreaAddResponse{PropertyPacket{Properties: dragonToNetworkProperties(dragonProps)}})
			if err != nil {
				return err
			}
		case *TusCommonAreaSettingsRequest:
			dragon, err := s.database.GetOnlineUrDragon()
			if err != nil {
				return err
			}

			err = dragon.SetProperties(networkToDragonProperties(request.Properties))
			if err != nil {
				return err
			}

			err = s.database.PutOnlineUrDragon(dragon)
			if err != nil {
				return err
			}

			err = client.Send(&TusCommonAreaSettingsResponse{PropertyPacket{Properties: request.Properties}})
			if err != nil {
				return err
			}
		case *DisconnectionRequest:
			err = client.Send(&DisconnectionResponse{BooleanPacket{Value: true}})
			if err != nil {
				return err
			}

			return nil
		case *TusUserAreaReadRequestHeader:
			client.startTransfer(s.config.UserAreaTimeout)
			userID, err := strconv.ParseUint(request.User, 16, 64)

			if err != nil {
				return client.diag.reject("invalid_target", err)
			}
			client.diag.begin("read", userID)
			printf("[AREA READ] target=%016X\n", userID)
			var area *UserArea
			var generation uint64
			track := s.config.Mode == access.Community
			var covered []bool
			missing := false
			if !track && s.emptyUnknownArea(userID) {
				area = NewUserArea()
				client.diag.event("unknown_target_empty_response", "storage_not_accessed")
			} else {
				var rewards *game.PawnRewards
				if track {
					snap, e := s.database.(db.CommunityStore).GetRewardSnapshot(userID)
					generation, rewards, err = snap.Generation, snap.Rewards, e
				} else {
					rewards, err = s.database.GetPawnRewards(userID)
				}
				if err != nil {
					return client.diag.reject("storage_read_failed", err)
				}
				missing = rewards == nil
				if rewards != nil && rewards.PawnUserID != userID {
					return client.diag.reject("storage_owner_mismatch", errors.New("pawn reward owner mismatch"))
				}
				area, err = pawnRewardsToUserArea(rewards)
				if err != nil {
					return client.diag.reject("storage_shape_invalid", err)
				}
			}

			if area == nil {
				area = NewUserArea()
				printf("[AREA INIT] target=%016X\n", userID)
			}
			if track && s.emptyUnknownArea(userID) {
				area, _ = senderView(area, client.participant.GalaxyUserID)
				missing = area.Revision == 0
				client.diag.event("unknown_target_sender_view", "only_authenticated_sender")
			}
			client.diag.snapshot("read_snapshot", area, missing)
			areaData, err := WriteUserArea(area)
			if err != nil {
				return client.diag.reject("read_pack_failed", err)
			}

			if err := s.authorizeAreaRead(client, userID); err != nil {
				return client.diag.reject(authorizationReason(err), err)
			}
			err = client.Send(&TusUserAreaReadResponseHeader{DataLength: uint32(len(areaData))})
			if err != nil {
				return err
			}

			if track {
				covered = make([]bool, len(areaData))
			}
		ReadLoop:
			for {
				response, err := client.Recv()
				if err != nil {
					return err
				}
				if err := s.authorizeAreaRead(client, userID); err != nil {
					return client.diag.reject(authorizationReason(err), err)
				}

				switch response := response.(type) {
				case *TusUserAreaReadRequestFooter:
					err = client.Send(&TusUserAreaReadResponseFooter{})
					if err != nil {
						return err
					}

					break ReadLoop
				case *TusUserAreaReadRequestData:
					chunkOffset := int(response.ChunkOffset)
					chunkLength := int(response.ChunkLength)

					if response.ChunkOffset > uint32(len(areaData)) || chunkLength > maxChunkLength || chunkLength > len(areaData)-chunkOffset {
						return client.diag.reject("read_chunk_range_invalid", errors.New("read user area failed: invalid size"))
					}

					if track {
						for i := chunkOffset; i < chunkOffset+chunkLength; i++ {
							covered[i] = true
						}
					}
					chunkData := areaData[chunkOffset : chunkOffset+chunkLength]
					err = client.Send(&TusUserAreaReadResponseData{DataChunkPacket{ChunkOffset: uint32(chunkOffset), ChunkData: chunkData}})
					if err != nil {
						return err
					}
				default:
					return client.diag.reject("read_packet_unexpected", fmt.Errorf("read user area failed: unexpected response %T", response))
				}
			}
			client.finishTransfer()
			if track {
				full := true
				for _, ok := range covered {
					if !ok {
						full = false
						break
					}
				}
				if full {
					localReads.record(userID, generation)
					s.actorReads(client.participant.GalaxyUserID).record(userID, generation)
					client.diag.event("native_snapshot_sent", "all_chunks_and_footer")
				} else {
					client.diag.event("native_snapshot_partial", "incomplete_chunk_coverage")
				}
			}
			client.diag.complete("area_read_complete")
		case *TusUserAreaWriteRequestHeader:
			client.startTransfer(s.config.UserAreaTimeout)
			userID, err := strconv.ParseUint(request.User, 16, 64)

			if err != nil {
				return client.diag.reject("invalid_target", err)
			}
			client.diag.begin("write", userID)
			generation, seen := localReads.lookup(userID)
			if !seen && s.config.Mode == access.Community {
				generation, seen = s.actorReads(client.participant.GalaxyUserID).lookup(userID)
			}
			printf("[AREA WRITE] target=%016X size=%d\n",
				userID, request.DataLength)
			transfer, err := newUserAreaTransfer(request.DataLength)
			if err != nil {
				return client.diag.reject("write_size_invalid", err)
			}

			const chunkLength = uint16(1024)
			err = client.Send(&TusUserAreaWriteResponseHeader{ChunkLength: chunkLength})
			if err != nil {
				return err
			}

		WriteLoop:
			for {
				response, err := client.Recv()
				if err != nil {
					return err
				}

				switch response := response.(type) {
				case *TusUserAreaWriteRequestFooter:
					if !transfer.complete() {
						return client.diag.reject("write_incomplete", errors.New("incomplete user area transfer"))
					}
					area, err := ReadUserArea(transfer.data)
					if err != nil {
						return client.diag.reject("write_decode_failed", err)
					}
					if area == nil {
						return client.diag.reject("write_nil_area", errors.New("decoded nil user area"))
					}

					rewards, err := userAreaToPawnRewards(userID, area)
					if err != nil {
						return client.diag.reject("write_conversion_failed", err)
					}
					if rewards == nil {
						return client.diag.reject("write_nil_rewards", errors.New("decoded nil pawn rewards"))
					}
					printf("[AREA CONTENT] target=%016X revision=%d\n",
						userID, area.Revision)

					for i, slot := range area.Slots {
						if slot.IsFree == 0 {
							printf("[REWARD] slot=%d sender=%016X count=%d refs=%v\n",
								i, slot.User, slot.ItemsCount, slot.Items)
						}
					}
					if !client.transferDeadline.IsZero() && !time.Now().Before(client.transferDeadline) {
						return client.diag.reject("write_transfer_expired", errors.New("user area transfer expired before commit"))
					}
					s.observeWriteDiagnostics(client, userID, area)
					op := s.areaWriteOperation(userID)
					if err := s.authorize(client, op, userID); err != nil {
						if s.config.Mode == access.Community {
							return client.diag.reject(authorizationReason(err), err)
						}
						return client.diag.reject("access_denied", err)
					}
					var trialRequest string
					mutated := true
					if s.config.Trial != nil {
						if s.config.Trial.Plan.ApprovalMode() == rewardtest.Automatic {
							client.diag.event("automatic_trial_admission_begin", s.config.Trial.Plan.Phase)
						} else {
							client.diag.event("operator_review_begin", s.config.Trial.Plan.Phase)
						}
						reviewCtx, stop := context.WithDeadline(client.operationContext, client.transferDeadline)
						commit, writeErr := s.config.Trial.WriteObserved(reviewCtx, client.participant.GalaxyUserID, userID, rewards, func(kind string, request rewardtest.Request) { client.diag.trialEvent(kind, request) })
						stop()
						err = writeErr
						trialRequest = commit.RequestID
					} else if s.config.Mode == access.Community {
						actor := client.participant.GalaxyUserID

						client.diag.event("native_snapshot_received", "complete_write_footer")
						if op == access.QueueArea {
							var reason string
							rewards, reason, err = queueCandidate(s.database.(db.CommunityStore), actor, userID, area, generation, seen)
							if err != nil {
								return client.diag.reject(reason, err)
							}
						}
						ctx, cancel := context.WithDeadline(client.operationContext, client.transferDeadline)
						action, e := s.database.(db.CommunityStore).CommunityWrite(actor, rewards, generation, seen, func() error {
							return s.config.AccessPolicy.Authorize(ctx, client.participant, op, userID)
						})
						cancel()
						if e != nil {
							return client.diag.reject(action, e)
						}
						mutated = action == "references_added" || action == "references_removed"
						client.diag.event("community_write_result", action)
						if op == access.QueueArea && mutated {
							client.diag.event("unknown_recipient_queued", "awaiting_enrollment")
						}
					} else {
						client.diag.event("commit_begin", "")
						err = s.database.PutPawnRewards(rewards)
					}
					if err != nil {
						if s.config.Trial != nil {
							client.diag.event("experimental_write_rejected", "no_success_footer")
						}
						return client.diag.reject("commit_failed", err)
					}
					if mutated {
						client.diag.committed()
					}

					if err = s.finishRewardResponse(client, trialRequest); err != nil {
						return err
					}

					break WriteLoop
				case *TusUserAreaWriteRequestData:
					chunkOffset := int(response.ChunkOffset)
					chunkData := response.ChunkData
					chunkLength := len(chunkData)

					if err := transfer.add(response.ChunkOffset, chunkData); err != nil {
						return client.diag.reject("write_chunk_invalid", err)
					}

					err = client.Send(&TusUserAreaWriteResponseData{DataChunkReferencePacket{ChunkOffset: uint32(chunkOffset), ChunkLength: uint16(chunkLength)}})
					if err != nil {
						return err
					}
				default:
					return client.diag.reject("write_packet_unexpected", fmt.Errorf("write user area failed: unexpected response %T", response))
				}
			}
			client.finishTransfer()
			client.diag.complete("area_write_complete")
		default:
			printf("unhandled request type: %T", request)

			err = disconnect(client)
			if err != nil {
				printf("%v disconnect failed (%T)\n", client, err)
				return err
			}
		}
	}
}

func (s *Server) finishRewardResponse(client *ClientConn, trialRequest string) error {
	client.diag.event("write_response_send_begin", "")
	sendErr := client.Send(&TusUserAreaWriteResponseFooter{})
	if sendErr == nil {
		client.diag.event("write_response_send_complete", "")
	}
	if s.config.Trial != nil {
		auditErr := s.config.Trial.Store.RecordTrialResponse(trialRequest, sendErr == nil)
		if auditErr != nil {
			client.diag.event("trial_response_audit_failed", "outcome_unknown")
			_ = s.config.Trial.Stop("response_audit_failed")
		}
		if sendErr != nil {
			_ = s.config.Trial.Stop("committed_response_failed")
		}
		if sendErr == nil {
			return auditErr
		}
	}
	return sendErr
}

func disconnect(client *ClientConn) error {
	err := client.Send(&DisconnectionNotification{})
	if err != nil {
		return err
	}

	return nil
}

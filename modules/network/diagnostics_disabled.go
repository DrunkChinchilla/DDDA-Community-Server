//go:build !diagnostics

package network

import "github.com/atvaark/dragons-dogma-server/modules/rewardtest"

// Diagnostic hooks compile to no-ops in the ordinary Phase 1 build.
type DiagnosticRecorder struct{}
type diagnosticConnection struct{}

func (*DiagnosticRecorder) Close() error                               { return nil }
func (*Server) startConnectionDiagnostics(int64) *diagnosticConnection { return nil }
func (*Server) observeWriteDiagnostics(*ClientConn, uint64, *UserArea) {}
func (*diagnosticConnection) closed(string)                            {}
func (*diagnosticConnection) participant(string)                       {}
func (*diagnosticConnection) authorization(string, uint64, string)     {}
func (*diagnosticConnection) begin(string, uint64)                     {}
func (*diagnosticConnection) snapshot(string, *UserArea, bool)         {}
func (*diagnosticConnection) complete(string)                          {}
func (*diagnosticConnection) committed()                               {}
func (*diagnosticConnection) trialEvent(string, rewardtest.Request)    {}
func (*diagnosticConnection) event(string, string)                     {}
func (*diagnosticConnection) packet(string, PacketHeader, string)      {}
func (*diagnosticConnection) reject(_ string, err error) error         { return err }
func diagnosticReason(error) string                                    { return "" }

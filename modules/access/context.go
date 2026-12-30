package access

import "context"

type participantContextKey struct{}

// WithParticipant carries only a server-authenticated in-process capability.
// No network header or caller-supplied ID is decoded into this context value.
func WithParticipant(ctx context.Context, p Participant) context.Context {
	return context.WithValue(ctx, participantContextKey{}, p)
}
func ParticipantFromContext(ctx context.Context) (Participant, bool) {
	p, ok := ctx.Value(participantContextKey{}).(Participant)
	return p, ok
}

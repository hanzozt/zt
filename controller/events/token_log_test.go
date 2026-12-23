package events

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/event"
	"github.com/stretchr/testify/require"
)

type sessionEventRecorder chan any

func (r sessionEventRecorder) AcceptApiSessionEvent(evt *event.ApiSessionEvent) { r <- evt }
func (r sessionEventRecorder) AcceptSessionEvent(evt *event.SessionEvent)       { r <- evt }

// session events are written to event logs
func TestSessionEventsOmitTokens(t *testing.T) {
	const token = "secret-session-token"
	closeNotify := make(chan struct{})
	defer close(closeNotify)

	dispatcher := NewDispatcher(closeNotify)
	recorder := make(sessionEventRecorder, 4)
	dispatcher.AddApiSessionEventHandler(recorder)
	dispatcher.AddSessionEventHandler(recorder)

	dispatcher.apiSessionCreated(&db.ApiSession{Token: token})
	dispatcher.apiSessionDeleted(&db.ApiSession{Token: token})
	dispatcher.sessionCreated(&db.Session{Token: token})
	dispatcher.sessionDeleted(&db.Session{Token: token})

	for i := 0; i < 4; i++ {
		select {
		case evt := <-recorder:
			b, err := json.Marshal(evt)
			require.NoError(t, err)
			require.NotContains(t, string(b), token)
		case <-time.After(5 * time.Second):
			t.Fatal("event not delivered")
		}
	}
}

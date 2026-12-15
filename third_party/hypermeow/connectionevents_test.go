package whatsmeow

import (
	"context"
	"testing"
	"time"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/store"
	"github.com/polymorfa/hypermeow/types/events"
	waLog "github.com/polymorfa/hypermeow/util/log"
)

// WUZAPI PATCH 19 (WUZAPI_PATCHES.md): recusas que a biblioteca trata com o
// auto-reconnect passam a emitir events.ConnectFailureRetrying.

// collectEvents registra os eventos despachados pelo cliente. Os eventos de
// conexão saem por `go cli.dispatchEvent`, então a coleta espera um pouco.
func collectEvents(t *testing.T, cli *Client) func() []any {
	t.Helper()
	ch := make(chan any, 16)
	cli.AddEventHandler(func(evt any) { ch <- evt })
	return func() []any {
		var got []any
		timeout := time.After(200 * time.Millisecond)
		for {
			select {
			case evt := <-ch:
				got = append(got, evt)
			case <-timeout:
				return got
			}
		}
	}
}

func newConnectionEventsClient() *Client {
	// Deleted: o store já apagado faz o Delete do logout voltar sem banco.
	return NewClient(&store.Device{Deleted: true}, waLog.Noop)
}

func TestConnectFailureRetryingEmission(t *testing.T) {
	cases := []struct {
		name          string
		node          *waBinary.Node
		stream        bool
		wantRetrying  *events.ConnectFailureRetrying
		wantLoggedOut bool
		wantExpected  bool
	}{
		{
			name: "failure 500 com mensagem",
			node: &waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{
				"reason": "500", "message": "biz vname fetch error",
			}},
			wantRetrying: &events.ConnectFailureRetrying{
				Reason: events.ConnectFailureInternalServerError, Message: "biz vname fetch error",
			},
		},
		{
			name:         "failure 503",
			node:         &waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{"reason": "503"}},
			wantRetrying: &events.ConnectFailureRetrying{Reason: events.ConnectFailureServiceUnavailable},
		},
		{
			name:          "failure 401 continua só LoggedOut",
			node:          &waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{"reason": "401"}},
			wantLoggedOut: true,
			wantExpected:  true,
		},
		{
			name:   "stream:error 503",
			node:   &waBinary.Node{Tag: "stream:error", Attrs: waBinary.Attrs{"code": "503"}},
			stream: true,
			wantRetrying: &events.ConnectFailureRetrying{
				Reason: events.ConnectFailureServiceUnavailable, Stream: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := newConnectionEventsClient()
			collect := collectEvents(t, cli)

			if tc.stream {
				cli.handleStreamError(context.Background(), tc.node)
			} else {
				cli.handleConnectFailure(context.Background(), tc.node)
			}
			got := collect()

			var retrying *events.ConnectFailureRetrying
			loggedOut := false
			for _, evt := range got {
				switch e := evt.(type) {
				case *events.ConnectFailureRetrying:
					retrying = e
				case *events.LoggedOut:
					loggedOut = true
				}
			}

			if tc.wantRetrying == nil {
				if retrying != nil {
					t.Errorf("ConnectFailureRetrying inesperado: %+v", retrying)
				}
			} else if retrying == nil {
				t.Errorf("ConnectFailureRetrying não emitido; eventos: %#v", got)
			} else if *retrying != *tc.wantRetrying {
				t.Errorf("ConnectFailureRetrying = %+v; want %+v", *retrying, *tc.wantRetrying)
			}
			if loggedOut != tc.wantLoggedOut {
				t.Errorf("LoggedOut emitido = %v; want %v", loggedOut, tc.wantLoggedOut)
			}
			// O auto-reconnect continua valendo nas recusas tratadas.
			if got := cli.isExpectedDisconnect(); got != tc.wantExpected {
				t.Errorf("isExpectedDisconnect = %v; want %v", got, tc.wantExpected)
			}
		})
	}
}

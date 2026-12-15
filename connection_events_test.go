package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	whatsmeow "github.com/polymorfa/hypermeow"
	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/store"
	"github.com/polymorfa/hypermeow/types/events"
	waLog "github.com/polymorfa/hypermeow/util/log"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Feature 035 (contracts/wuzapi-session.md): eventos de conexão enviados ao
// manager e linhas de log de conexão.

// captureNotifications roda fn com o stdout redirecionado e devolve as
// notificações JSON-RPC escritas (o modo stdio entrega os webhooks assim).
func captureNotifications(t *testing.T, fn func()) []jsonRpcNotification {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		data, _ := io.ReadAll(r)
		done <- data
	}()
	fn()
	os.Stdout = saved
	w.Close()
	data := <-done

	var out []jsonRpcNotification
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var n jsonRpcNotification
		if err := json.Unmarshal(scanner.Bytes(), &n); err == nil && n.Method != "" {
			out = append(out, n)
		}
	}
	return out
}

func newStdioTestClient(t *testing.T, userID string) *MyClient {
	t.Helper()
	s := makeTestServer(t)
	s.mode = Stdio
	if _, err := s.db.Exec(`INSERT INTO users (id, name, token, events, connected) VALUES ($1,$2,$3,$4,$5)`,
		userID, "tester", "tok-"+userID, "All", 1); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() { clientManager.deleteSessionState(userID) })
	return &MyClient{
		WAClient: whatsmeow.NewClient(&store.Device{}, waLog.Noop),
		userID:   userID,
		token:    "tok-" + userID,
		db:       s.db,
		s:        s,
	}
}

func eventPayload(t *testing.T, n jsonRpcNotification) map[string]interface{} {
	t.Helper()
	evt, ok := n.Params["event"].(map[string]interface{})
	if !ok {
		t.Fatalf("event ausente ou fora do formato: %#v", n.Params["event"])
	}
	return evt
}

func TestConnectionEventsWebhook(t *testing.T) {
	mycli := newStdioTestClient(t, "u-conn-events")
	rawNode := &waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{"from": "5511999998888@s.whatsapp.net"}}

	t.Run("StreamReplaced chega ao manager", func(t *testing.T) {
		got := captureNotifications(t, func() { mycli.myEventHandler(&events.StreamReplaced{}) })
		if len(got) != 1 || got[0].Method != "StreamReplaced" {
			t.Fatalf("notificações = %#v; want uma StreamReplaced", got)
		}
	})

	t.Run("ConnectFailureRetrying leva Reason, Message redigida e Stream", func(t *testing.T) {
		got := captureNotifications(t, func() {
			mycli.myEventHandler(&events.ConnectFailureRetrying{
				Reason:  events.ConnectFailureInternalServerError,
				Message: "biz vname fetch error 5511999998888@s.whatsapp.net",
			})
		})
		if len(got) != 1 || got[0].Method != "ConnectFailureRetrying" {
			t.Fatalf("notificações = %#v; want uma ConnectFailureRetrying", got)
		}
		evt := eventPayload(t, got[0])
		if evt["Reason"] != float64(500) || evt["Message"] != "biz vname fetch error ***" || evt["Stream"] != false {
			t.Errorf("event = %v", evt)
		}
		if st := clientManager.getSessionState(mycli.userID); !st.reconnecting {
			t.Error("ConnectFailureRetrying não marcou a sessão como em reconexão")
		}
	})

	t.Run("ConnectFailure sem Raw", func(t *testing.T) {
		got := captureNotifications(t, func() {
			mycli.myEventHandler(&events.ConnectFailure{Reason: events.ConnectFailureClientUnknown, Message: "x", Raw: rawNode})
		})
		if len(got) != 1 {
			t.Fatalf("notificações = %#v", got)
		}
		evt := eventPayload(t, got[0])
		if _, ok := evt["Raw"]; ok || evt["Reason"] != float64(418) {
			t.Errorf("event = %v; want Reason 418 e sem Raw", evt)
		}
	})

	t.Run("StreamError sem Raw", func(t *testing.T) {
		got := captureNotifications(t, func() {
			mycli.myEventHandler(&events.StreamError{Code: "515", Raw: rawNode})
		})
		if len(got) != 1 {
			t.Fatalf("notificações = %#v", got)
		}
		evt := eventPayload(t, got[0])
		if _, ok := evt["Raw"]; ok || evt["Code"] != "515" {
			t.Errorf("event = %v; want Code 515 e sem Raw", evt)
		}
		if strings.Contains(got[0].Params["event"].(map[string]interface{})["Code"].(string), "5511") {
			t.Error("JID do nó cru vazou")
		}
	})
}

// Com WUZAPI_LOG_LEVEL=error, as linhas de conexão aparecem em warn com a
// instância; uma linha info comum continua fora.
func TestConnectionLogLinesWithErrorLevel(t *testing.T) {
	var buf bytes.Buffer
	savedGlobal, savedConn := log.Logger, connectionLogger
	t.Cleanup(func() { log.Logger, connectionLogger = savedGlobal, savedConn })

	log.Logger = zerolog.New(&buf).Level(zerolog.ErrorLevel)
	configureConnectionLogger(log.Logger, zerolog.ErrorLevel)

	mycli := newStdioTestClient(t, "u-conn-log")
	captureNotifications(t, func() {
		mycli.myEventHandler(&events.LoggedOut{Reason: events.ConnectFailureLoggedOut})
		mycli.myEventHandler(&events.ConnectFailureRetrying{Reason: 503, Stream: true})
	})
	log.Info().Msg("linha rotineira")

	lines := decodeLogLines(t, &buf)
	types := map[string]bool{}
	for _, line := range lines {
		if line["message"] == "linha rotineira" {
			t.Error("linha info apareceu com o nível geral em error")
		}
		if line["message"] == "Connection event" {
			if line["level"] != "warn" || line["instanceId"] != "u-conn-log" {
				t.Errorf("linha de conexão fora do formato: %v", line)
			}
			types[line["type"].(string)] = true
		}
	}
	if !types["LoggedOut"] || !types["ConnectFailureRetrying"] {
		t.Errorf("linhas de conexão ausentes; tipos vistos: %v\n%s", types, buf.String())
	}
}

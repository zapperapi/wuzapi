package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/store"
	"github.com/polymorfa/hypermeow/types/events"
	waLog "github.com/polymorfa/hypermeow/util/log"
)

// Feature 035 (research R5): tabela de decisão do POST /session/connect.
func TestDecideConnectFor(t *testing.T) {
	now := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	recent := waSessionState{reconnecting: true, lastActivityAt: now.Add(-14 * time.Minute)}
	stale := waSessionState{reconnecting: true, lastActivityAt: now.Add(-15 * time.Minute)}
	idle := waSessionState{reconnecting: false, lastActivityAt: now.Add(-time.Minute)}

	cases := []struct {
		name        string
		hasClient   bool
		isConnected bool
		state       waSessionState
		want        connectDecision
	}{
		{"sem cliente cria", false, false, waSessionState{}, connectCreate},
		{"sem cliente ignora estado antigo", false, false, recent, connectCreate},
		{"conectado recusa", true, true, idle, connectAlreadyConnected},
		{"conectado recusa mesmo em reconexão", true, true, recent, connectAlreadyConnected},
		{"reconexão com atividade recente espera", true, false, recent, connectReconnecting},
		{"reconexão sem atividade há 15 min troca", true, false, stale, connectReplace},
		{"cliente parado troca", true, false, idle, connectReplace},
		{"cliente sem estado troca", true, false, waSessionState{}, connectReplace},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := decideConnectFor(tc.hasClient, tc.isConnected, tc.state, now); got != tc.want {
				t.Errorf("decideConnectFor = %s; want %s", got, tc.want)
			}
		})
	}
}

func TestApplyConnectionEvent(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)

	cases := []struct {
		event            string
		from             bool
		wantReconnecting bool
	}{
		{connEvtDisconnected, false, true},
		{connEvtConnectFailureRetrying, false, true},
		{connEvtConnected, true, false},
		{connEvtLoggedOut, true, false},
		{connEvtStreamReplaced, true, false},
		{connEvtTemporaryBan, true, false},
		{connEvtClientOutdated, true, false},
		{connEvtConnectFailure, true, false},
		{connEvtKeepAliveTimeout, true, true},
		{connEvtKeepAliveTimeout, false, false},
		{connEvtKeepAliveRestored, true, true},
		{connEvtKeepAliveRestored, false, false},
	}
	for _, tc := range cases {
		next, ok := applyConnectionEvent(waSessionState{reconnecting: tc.from, lastActivityAt: t0}, tc.event, t1)
		if !ok {
			t.Errorf("%s: evento de conexão não reconhecido", tc.event)
			continue
		}
		if next.reconnecting != tc.wantReconnecting {
			t.Errorf("%s (de reconnecting=%v): reconnecting = %v; want %v", tc.event, tc.from, next.reconnecting, tc.wantReconnecting)
		}
		if !next.lastActivityAt.Equal(t1) {
			t.Errorf("%s: lastActivityAt = %v; want %v", tc.event, next.lastActivityAt, t1)
		}
	}

	// Eventos que não são de conexão não mexem no estado.
	before := waSessionState{reconnecting: true, lastActivityAt: t0}
	next, ok := applyConnectionEvent(before, "Message", t1)
	if ok || next != before {
		t.Errorf("evento fora da lista alterou o estado: ok=%v next=%+v", ok, next)
	}
}

func TestConnectionEventType(t *testing.T) {
	cases := map[string]interface{}{
		connEvtConnected:         &events.Connected{},
		connEvtDisconnected:      &events.Disconnected{},
		connEvtLoggedOut:         &events.LoggedOut{},
		connEvtStreamReplaced:    &events.StreamReplaced{},
		connEvtTemporaryBan:      &events.TemporaryBan{},
		connEvtClientOutdated:    &events.ClientOutdated{},
		connEvtConnectFailure:    &events.ConnectFailure{},
		connEvtKeepAliveTimeout:  &events.KeepAliveTimeout{},
		connEvtKeepAliveRestored: &events.KeepAliveRestored{},
	}
	for want, evt := range cases {
		if got := connectionEventType(evt); got != want {
			t.Errorf("connectionEventType(%T) = %q; want %q", evt, got, want)
		}
	}
	if got := connectionEventType(&events.Message{}); got != "" {
		t.Errorf("connectionEventType(Message) = %q; want vazio", got)
	}
}

// O estado guardado no clientManager segue os eventos recebidos pelo handler e
// orienta a decisão do connect.
func TestClientManagerSessionState(t *testing.T) {
	const u = "u-session-state"
	t.Cleanup(func() {
		clientManager.DeleteWhatsmeowClient(u)
		clientManager.deleteSessionState(u)
	})

	now := time.Now()
	client := whatsmeow.NewClient(&store.Device{}, waLog.Noop)
	clientManager.SetWhatsmeowClient(u, client)

	// Cliente recém-criado: a primeira conexão está em andamento.
	clientManager.startSessionState(u, now)
	if got := decideConnect(u, now); got != connectReconnecting {
		t.Fatalf("cliente recém-criado: decideConnect = %s; want reconnecting", got)
	}

	// Um evento terminal deixa o cliente parado: o connect troca.
	markConnectionEvent(u, &events.ClientOutdated{})
	if got := decideConnect(u, time.Now()); got != connectReplace {
		t.Fatalf("depois de ClientOutdated: decideConnect = %s; want replace", got)
	}

	// Uma queda com auto-reconnect volta a "em reconexão".
	markConnectionEvent(u, &events.Disconnected{})
	if got := decideConnect(u, time.Now()); got != connectReconnecting {
		t.Fatalf("depois de Disconnected: decideConnect = %s; want reconnecting", got)
	}

	// Sem atividade há 15 minutos, o cliente é tratado como parado.
	if got := decideConnect(u, time.Now().Add(reconnectingStaleAfter)); got != connectReplace {
		t.Fatalf("sem atividade há 15 min: decideConnect = %s; want replace", got)
	}

	clientManager.DeleteWhatsmeowClient(u)
	if got := decideConnect(u, time.Now()); got != connectCreate {
		t.Fatalf("sem cliente: decideConnect = %s; want create", got)
	}
}

// Pelo router: com a biblioteca reconectando, o connect responde 202 e não
// cria outro cliente.
func TestConnectRespondsReconnecting(t *testing.T) {
	s := makeTestServer(t)
	const (
		u     = "u-connect-202"
		token = "tok-connect-202"
	)
	if _, err := s.db.Exec(`INSERT INTO users (id, name, token, connected) VALUES ($1,$2,$3,$4)`, u, "tester", token, 1); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	client := whatsmeow.NewClient(&store.Device{}, waLog.Noop)
	clientManager.SetWhatsmeowClient(u, client)
	clientManager.startSessionState(u, time.Now())
	clientManager.markConnectionEvent(u, connEvtDisconnected, time.Now())
	t.Cleanup(func() {
		clientManager.DeleteWhatsmeowClient(u)
		clientManager.deleteSessionState(u)
	})

	body, _ := json.Marshal(map[string]interface{}{"Immediate": true, "Subscribe": []string{"All"}})
	req := httptest.NewRequest(http.MethodPost, "/session/connect", bytes.NewReader(body))
	req.Header.Set("token", token)
	rr := httptest.NewRecorder()
	s.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d; want 202: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("resposta inválida: %v", err)
	}
	if resp.Data["details"] != "reconnecting" {
		t.Errorf("details = %v; want reconnecting", resp.Data["details"])
	}
	if clientManager.GetWhatsmeowClient(u) != client {
		t.Error("o connect trocou o cliente que estava reconectando")
	}
}

// O /session/status expõe se há device vinculado, independente do loggedIn.
func TestSessionPaired(t *testing.T) {
	jid, _ := parseJID("5511999998888:12@s.whatsapp.net")
	paired := whatsmeow.NewClient(&store.Device{ID: &jid}, waLog.Noop)
	unpaired := whatsmeow.NewClient(&store.Device{}, waLog.Noop)

	if !sessionPaired(paired, "") {
		t.Error("cliente com device vinculado: sessionPaired = false; want true")
	}
	if paired.IsLoggedIn() {
		t.Fatal("pré-condição: um cliente que não autenticou deve ter IsLoggedIn = false")
	}
	if sessionPaired(unpaired, "5511999998888:12@s.whatsapp.net") {
		t.Error("cliente sem device (pareamento ou logout): sessionPaired = true; want false")
	}
	if sessionPaired(nil, "") {
		t.Error("sem cliente e sem jid: sessionPaired = true; want false")
	}
}

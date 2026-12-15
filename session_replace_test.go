package main

import (
	"testing"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/store"
	waLog "github.com/polymorfa/hypermeow/util/log"
)

// startFakeSession registra um cliente como o startClient faz e devolve o
// cliente, o MyClient e um canal fechado quando o goroutine da sessão termina.
func startFakeSession(t *testing.T, s *server, userID string) (*whatsmeow.Client, *MyClient, chan bool, chan struct{}) {
	t.Helper()
	client := whatsmeow.NewClient(&store.Device{}, waLog.Noop)
	mycli := &MyClient{WAClient: client, userID: userID, db: s.db, s: s}
	mycli.eventHandlerID = client.AddEventHandler(func(interface{}) {})
	clientManager.SetWhatsmeowClient(userID, client)
	clientManager.SetMyClient(userID, mycli)
	clientManager.startSessionState(userID, time.Now())

	kill := make(chan bool, 1)
	setKillChannel(userID, kill)
	done := make(chan struct{})
	go func() {
		s.finishSession(userID, client, kill, <-kill)
		close(done)
	}()
	return client, mycli, kill, done
}

func waitSessionEnd(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("o goroutine da sessão não terminou")
	}
}

func userConnected(t *testing.T, s *server, userID string) int {
	t.Helper()
	var connected int
	if err := s.db.Get(&connected, `SELECT connected FROM users WHERE id=$1`, userID); err != nil {
		t.Fatalf("ler users.connected: %v", err)
	}
	return connected
}

// Feature 035 (research R5): a troca de cliente encerra o anterior, remove o
// handler de eventos dele e mantém a sessão marcada como vinculada.
func TestReplaceSessionKeepsUserConnected(t *testing.T) {
	s := makeTestServer(t)
	const u = "u-replace"
	if _, err := s.db.Exec(`INSERT INTO users (id, name, token, connected) VALUES ($1,$2,$3,$4)`, u, "tester", "tok-replace", 1); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		clientManager.DeleteWhatsmeowClient(u)
		clientManager.DeleteMyClient(u)
		clientManager.deleteSessionState(u)
	})

	oldClient, oldMy, _, done := startFakeSession(t, s, u)

	replaceSession(u)
	waitSessionEnd(t, done)

	if oldClient.RemoveEventHandler(oldMy.eventHandlerID) {
		t.Error("o handler de eventos do cliente anterior continuava registrado")
	}
	if got := userConnected(t, s, u); got != 1 {
		t.Errorf("users.connected = %d depois da troca; want 1", got)
	}
	if clientManager.GetWhatsmeowClient(u) != nil || clientManager.GetMyClient(u) != nil {
		t.Error("o clientManager ainda guardava o cliente anterior")
	}
	if _, ok := getKillChannel(u); ok {
		t.Error("o canal de encerramento do cliente anterior continuava registrado")
	}

	// O connect cria o cliente novo em seguida; o goroutine anterior, já
	// encerrado, não pode apagá-lo.
	newClient, _, _, newDone := startFakeSession(t, s, u)
	if clientManager.GetWhatsmeowClient(u) != newClient {
		t.Fatal("GetWhatsmeowClient não devolveu o cliente novo")
	}

	// Encerrar o cliente novo pelo caminho normal ainda marca a sessão como
	// desconectada.
	signalKill(u)
	waitSessionEnd(t, newDone)
	if got := userConnected(t, s, u); got != 0 {
		t.Errorf("users.connected = %d depois do kill normal; want 0", got)
	}
}

// Logout e /session/disconnect continuam gravando connected = 0.
func TestTerminateSessionMarksUserDisconnected(t *testing.T) {
	s := makeTestServer(t)
	const u = "u-terminate"
	if _, err := s.db.Exec(`INSERT INTO users (id, name, token, connected) VALUES ($1,$2,$3,$4)`, u, "tester", "tok-terminate", 1); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		clientManager.DeleteWhatsmeowClient(u)
		clientManager.DeleteMyClient(u)
		clientManager.deleteSessionState(u)
	})

	_, _, _, done := startFakeSession(t, s, u)
	signalKill(u)
	waitSessionEnd(t, done)

	if got := userConnected(t, s, u); got != 0 {
		t.Errorf("users.connected = %d; want 0", got)
	}
	if clientManager.GetWhatsmeowClient(u) != nil {
		t.Error("o cliente continuava no clientManager depois do encerramento")
	}
	if st := clientManager.getSessionState(u); st != (waSessionState{}) {
		t.Errorf("estado de sessão não foi apagado: %+v", st)
	}
}

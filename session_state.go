package main

import (
	"context"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/types/events"
)

// Estado de sessão por instância (feature 035, research R5).
//
// O POST /session/connect não pode criar um segundo cliente enquanto o primeiro
// ainda se reconecta sozinho: o cliente anterior ficava órfão, conectado ao
// WhatsApp, e o /session/status passava a ler o cliente novo, parado. O estado
// abaixo diz se o cliente atual está em reconexão e quando deu o último sinal
// de vida, para o connect decidir entre recusar, esperar ou trocar o cliente.
// Nada disso é persistido; users.connected mantém a semântica de "sessão não
// deslogada".

// reconnectingStaleAfter é o tempo sem nenhum evento de conexão depois do qual
// um cliente em reconexão é tratado como parado. Fica acima da maior espera do
// auto-reconnect da biblioteca (cerca de 5 minutos depois de horas de recusas).
const reconnectingStaleAfter = 15 * time.Minute

// waSessionState é o estado em memória do cliente ativo de uma instância.
type waSessionState struct {
	// reconnecting liga quando o cliente perde a conexão e a biblioteca vai
	// tentar de novo, e desliga quando ele conecta ou recebe um evento terminal.
	reconnecting bool
	// lastActivityAt é o último evento de conexão recebido do cliente.
	lastActivityAt time.Time
}

// connectDecision é o que o POST /session/connect faz com a sessão.
type connectDecision int

const (
	// connectCreate: não há cliente; cria um, como antes.
	connectCreate connectDecision = iota
	// connectAlreadyConnected: o cliente está conectado; responde 409.
	connectAlreadyConnected
	// connectReconnecting: a biblioteca está reconectando; responde 202.
	connectReconnecting
	// connectReplace: o cliente existe, mas está parado; encerra e cria outro.
	connectReplace
)

func (d connectDecision) String() string {
	switch d {
	case connectCreate:
		return "create"
	case connectAlreadyConnected:
		return "already_connected"
	case connectReconnecting:
		return "reconnecting"
	case connectReplace:
		return "replace"
	default:
		return "unknown"
	}
}

// Tipos de evento de conexão acompanhados pelo estado de sessão. Os nomes são
// os mesmos usados no campo `type` do webhook enviado ao manager.
const (
	connEvtConnected              = "Connected"
	connEvtDisconnected           = "Disconnected"
	connEvtLoggedOut              = "LoggedOut"
	connEvtStreamReplaced         = "StreamReplaced"
	connEvtTemporaryBan           = "TemporaryBan"
	connEvtClientOutdated         = "ClientOutdated"
	connEvtConnectFailure         = "ConnectFailure"
	connEvtConnectFailureRetrying = "ConnectFailureRetrying"
	connEvtKeepAliveTimeout       = "KeepAliveTimeout"
	connEvtKeepAliveRestored      = "KeepAliveRestored"
)

// applyConnectionEvent devolve o estado depois de um evento de conexão.
// Eventos fora da lista não mudam o estado; ok indica se o evento é de conexão.
func applyConnectionEvent(st waSessionState, eventType string, now time.Time) (next waSessionState, ok bool) {
	switch eventType {
	case connEvtDisconnected, connEvtConnectFailureRetrying:
		st.reconnecting = true
	case connEvtConnected, connEvtLoggedOut, connEvtStreamReplaced, connEvtTemporaryBan,
		connEvtClientOutdated, connEvtConnectFailure:
		st.reconnecting = false
	case connEvtKeepAliveTimeout, connEvtKeepAliveRestored:
		// Só atualizam o sinal de vida.
	default:
		return st, false
	}
	st.lastActivityAt = now
	return st, true
}

// decideConnectFor é a tabela de decisão do POST /session/connect.
func decideConnectFor(hasClient, isConnected bool, st waSessionState, now time.Time) connectDecision {
	if !hasClient {
		return connectCreate
	}
	if isConnected {
		return connectAlreadyConnected
	}
	if st.reconnecting && now.Sub(st.lastActivityAt) < reconnectingStaleAfter {
		return connectReconnecting
	}
	return connectReplace
}

// connectionEventType devolve o tipo de um evento de conexão da biblioteca, ou
// "" quando o evento não é de conexão.
func connectionEventType(rawEvt interface{}) string {
	switch rawEvt.(type) {
	case *events.Connected:
		return connEvtConnected
	case *events.Disconnected:
		return connEvtDisconnected
	case *events.LoggedOut:
		return connEvtLoggedOut
	case *events.StreamReplaced:
		return connEvtStreamReplaced
	case *events.TemporaryBan:
		return connEvtTemporaryBan
	case *events.ClientOutdated:
		return connEvtClientOutdated
	case *events.ConnectFailure:
		return connEvtConnectFailure
	case *events.ConnectFailureRetrying:
		return connEvtConnectFailureRetrying
	case *events.KeepAliveTimeout:
		return connEvtKeepAliveTimeout
	case *events.KeepAliveRestored:
		return connEvtKeepAliveRestored
	default:
		return ""
	}
}

// startSessionState registra o estado de um cliente recém-criado. Ele nasce
// "em reconexão": a primeira conexão está em andamento, e um connect repetido
// nesse intervalo não pode trocar o cliente.
func (cm *ClientManager) startSessionState(userID string, now time.Time) {
	cm.Lock()
	defer cm.Unlock()
	cm.sessionStates[userID] = waSessionState{reconnecting: true, lastActivityAt: now}
}

// markConnectionEvent aplica um evento de conexão ao estado da instância.
func (cm *ClientManager) markConnectionEvent(userID, eventType string, now time.Time) {
	cm.Lock()
	defer cm.Unlock()
	if next, ok := applyConnectionEvent(cm.sessionStates[userID], eventType, now); ok {
		cm.sessionStates[userID] = next
	}
}

// deleteSessionState apaga o estado quando a sessão é encerrada.
func (cm *ClientManager) deleteSessionState(userID string) {
	cm.Lock()
	defer cm.Unlock()
	delete(cm.sessionStates, userID)
}

// getSessionState devolve o estado atual da instância.
func (cm *ClientManager) getSessionState(userID string) waSessionState {
	cm.RLock()
	defer cm.RUnlock()
	return cm.sessionStates[userID]
}

// markConnectionEvent registra no estado global um evento recebido pelo
// myEventHandler.
func markConnectionEvent(userID string, rawEvt interface{}) {
	if eventType := connectionEventType(rawEvt); eventType != "" {
		clientManager.markConnectionEvent(userID, eventType, time.Now())
	}
}

// decideConnect decide o POST /session/connect a partir do cliente e do estado
// guardados no clientManager.
func decideConnect(userID string, now time.Time) connectDecision {
	client := clientManager.GetWhatsmeowClient(userID)
	if client == nil {
		return connectCreate
	}
	return decideConnectFor(true, client.IsConnected(), clientManager.getSessionState(userID), now)
}

// sessionPaired diz se a instância tem um device vinculado ao WhatsApp, mesmo
// com o cliente desconectado (feature 035). O loggedIn do /session/status não
// serve para isso: a biblioteca só o liga depois de um login bem-sucedido do
// cliente atual e o desliga em qualquer stream error, então uma sessão vinculada
// que está sendo recusada pelo WhatsApp aparece como loggedIn=false. O logout
// apaga o device do store (Store.ID passa a nil), e é isso que se confere aqui.
func sessionPaired(waClient *whatsmeow.Client, jid string) bool {
	if waClient != nil && waClient.Store != nil {
		return waClient.Store.ID != nil
	}
	if jid == "" || container == nil {
		return false
	}
	parsed, ok := parseJID(jid)
	if !ok {
		return false
	}
	device, err := container.GetDevice(context.Background(), parsed)
	return err == nil && device != nil && device.ID != nil
}

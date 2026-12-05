package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types/events"
	"github.com/rs/zerolog/log"
	"go.mau.fi/util/random"
	"google.golang.org/protobuf/proto"
)

// Evento da spec 033 (US3, R9): criação e resposta. O manager confere nome,
// descrição e datas; aqui só se monta o protocolo.

type eventInput struct {
	Name        string
	Description string
	// StartSeconds e EndSeconds são Unix em segundos. EndSeconds zero é sem fim.
	StartSeconds int64
	EndSeconds   int64
	Location     string
}

// buildEventMessage monta `eventMessage` com o `messageSecret` de 32 bytes: é
// ele que cifra as respostas.
func buildEventMessage(in eventInput, ci *waE2E.ContextInfo) (*waE2E.Message, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("missing Name in Payload")
	}
	if in.StartSeconds <= 0 {
		return nil, errors.New("missing Start in Payload")
	}
	if in.EndSeconds != 0 && in.EndSeconds <= in.StartSeconds {
		return nil, errors.New("End must be after Start")
	}
	event := &waE2E.EventMessage{
		Name:       proto.String(in.Name),
		StartTime:  proto.Int64(in.StartSeconds),
		IsCanceled: proto.Bool(false),
	}
	if in.Description != "" {
		event.Description = proto.String(in.Description)
	}
	if in.EndSeconds != 0 {
		event.EndTime = proto.Int64(in.EndSeconds)
	}
	if in.Location != "" {
		event.Location = &waE2E.LocationMessage{Name: proto.String(in.Location)}
	}
	if ci != nil {
		event.ContextInfo = proto.Clone(ci).(*waE2E.ContextInfo)
	}
	return &waE2E.Message{
		EventMessage:       event,
		MessageContextInfo: &waE2E.MessageContextInfo{MessageSecret: random.Bytes(32)},
	}, nil
}

// decodeEventResponse lê o texto claro de `encEventResponseMessage`.
func decodeEventResponse(plaintext []byte) (string, error) {
	var msg waE2E.EventResponseMessage
	if err := proto.Unmarshal(plaintext, &msg); err != nil {
		return "", fmt.Errorf("failed to decode event response protobuf: %w", err)
	}
	switch msg.GetResponse() {
	case waE2E.EventResponseMessage_GOING:
		return "going", nil
	case waE2E.EventResponseMessage_NOT_GOING:
		return "not_going", nil
	case waE2E.EventResponseMessage_MAYBE:
		return "maybe", nil
	}
	return "", errors.New("unknown event response")
}

// eventResponsePayload é o que o webhook leva em `eventResponse`.
func eventResponsePayload(eventID, response string) map[string]interface{} {
	return map[string]interface{}{"eventId": eventID, "response": response}
}

// decryptEventResponse decifra a resposta com o segredo do evento. O hypermeow
// não a trata em DecryptSecretEncryptedMessage, então o caminho é o de baixo
// nível, com o rótulo "Event Response".
func decryptEventResponse(ctx context.Context, client *whatsmeow.Client, evt *events.Message, enc *waE2E.EncEventResponseMessage) (map[string]interface{}, error) {
	plaintext, err := client.DangerousInternals().DecryptMsgSecret(ctx, evt, whatsmeow.EncSecretEventResponse, enc, enc.GetEventCreationMessageKey())
	if err != nil {
		return nil, err
	}
	response, err := decodeEventResponse(plaintext)
	if err != nil {
		return nil, err
	}
	return eventResponsePayload(enc.GetEventCreationMessageKey().GetID(), response), nil
}

// SendEvent: POST /chat/send/event.
func (s *server) SendEvent() http.HandlerFunc {
	type eventStruct struct {
		Phone         string
		Name          string
		Description   string
		Start         int64 // Unix, em segundos
		End           int64 // Unix, em segundos; zero é sem fim
		Location      string
		Id            string
		ContextInfo   waE2E.ContextInfo
		QuotedMessage *waE2E.Message `json:"QuotedMessage,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t eventStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg, err := buildEventMessage(eventInput{
			Name: t.Name, Description: t.Description, StartSeconds: t.Start, EndSeconds: t.End, Location: t.Location,
		}, composeContextInfo(&t.ContextInfo, t.QuotedMessage))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msgid := t.Id
		if msgid == "" {
			msgid = client.GenerateMessageID()
		}
		resp, err := client.SendMessage(context.Background(), recipient, msg, whatsmeow.SendRequestExtra{ID: msgid})
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending event: %w", err))
			return
		}
		log.Info().Str("id", msgid).Msg("Event sent")
		s.respondSent(w, r, "Sent", msgid, resp.Timestamp)
	}
}

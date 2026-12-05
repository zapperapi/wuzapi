package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Vários contatos numa mensagem só (spec 033, R6): `contactsArrayMessage`.

const (
	contactsArrayMaxContacts = 257       // group_size_limit do Web
	contactsArrayMaxVcards   = 64 * 1024 // acima disso o Web manda como documento; aqui recusa
)

type contactInput struct {
	DisplayName string
	Vcard       string
}

// buildContactsArray monta o array a partir dos contatos pedidos, na ordem dada.
func buildContactsArray(contacts []contactInput, ci *waE2E.ContextInfo) (*waE2E.Message, error) {
	if len(contacts) == 0 {
		return nil, errors.New("missing Contacts in Payload")
	}
	if len(contacts) > contactsArrayMaxContacts {
		return nil, fmt.Errorf("at most %d contacts per message", contactsArrayMaxContacts)
	}

	out := make([]*waE2E.ContactMessage, 0, len(contacts))
	total := 0
	for i, c := range contacts {
		if c.DisplayName == "" {
			return nil, fmt.Errorf("missing DisplayName in contact %d", i)
		}
		if c.Vcard == "" {
			return nil, fmt.Errorf("missing Vcard in contact %d", i)
		}
		total += len(c.Vcard)
		out = append(out, &waE2E.ContactMessage{
			DisplayName: proto.String(c.DisplayName),
			Vcard:       proto.String(c.Vcard),
		})
	}
	if total > contactsArrayMaxVcards {
		return nil, fmt.Errorf("vCards add up to more than %d KB", contactsArrayMaxVcards/1024)
	}

	display := contacts[0].DisplayName
	if len(contacts) > 1 {
		display = fmt.Sprintf("%d contacts", len(contacts))
	}
	return &waE2E.Message{ContactsArrayMessage: &waE2E.ContactsArrayMessage{
		DisplayName: proto.String(display),
		Contacts:    out,
		ContextInfo: ci,
	}}, nil
}

// SendContacts: POST /chat/send/contacts.
func (s *server) SendContacts() http.HandlerFunc {
	type contactsStruct struct {
		Phone         string
		Id            string
		Contacts      []contactInput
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

		var t contactsStruct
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
		msg, err := buildContactsArray(t.Contacts, composeContextInfo(&t.ContextInfo, t.QuotedMessage))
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
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending message: %w", err))
			return
		}

		historyLimit, _ := strconv.Atoi(r.Context().Value("userinfo").(Values).Get("History"))
		if historyLimit > 0 {
			s.saveOutgoingMessageToHistory(txtid, recipient.String(), msgid, "contacts", msg.GetContactsArrayMessage().GetDisplayName(), "", historyLimit)
		}
		token := r.Context().Value("userinfo").(Values).Get("Token")
		s.publishSentMessageEvent(token, txtid, txtid, recipient, msgid, msg, resp.Timestamp)

		log.Info().Str("timestamp", fmt.Sprintf("%v", resp.Timestamp)).Str("id", msgid).Msg("Message sent")
		body, _ := json.Marshal(map[string]interface{}{"Details": "Sent", "Timestamp": resp.Timestamp.Unix(), "Id": msgid})
		s.Respond(w, r, http.StatusOK, string(body))
	}
}

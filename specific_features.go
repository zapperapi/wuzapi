package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"go.mau.fi/util/random"
	"google.golang.org/protobuf/proto"
)

// Recursos de conversa de uso específico (spec 033, US8): spoiler, etiqueta de
// membro e pedir ou compartilhar o número de telefone. A menção nativa a todos
// ("@all") não tem código próprio: é `ContextInfo.NonJIDMentions = 1`, que
// `applyContextExtras` já leva do corpo para a mensagem.

const (
	memberLabelMinRunes = 2
	memberLabelMaxRunes = 30
)

// markSpoiler liga `isSpoiler` no ContextInfo do texto ou da legenda. Devolve
// falso quando a mensagem não tem texto longo nem legenda.
func markSpoiler(msg *waE2E.Message) bool {
	if msg == nil {
		return false
	}
	var ci **waE2E.ContextInfo
	switch {
	case msg.ExtendedTextMessage != nil:
		ci = &msg.ExtendedTextMessage.ContextInfo
	case msg.ImageMessage != nil:
		ci = &msg.ImageMessage.ContextInfo
	case msg.VideoMessage != nil:
		ci = &msg.VideoMessage.ContextInfo
	case msg.DocumentMessage != nil:
		ci = &msg.DocumentMessage.ContextInfo
	default:
		return false
	}
	if *ci == nil {
		*ci = &waE2E.ContextInfo{}
	}
	(*ci).IsSpoiler = proto.Bool(true)
	return true
}

// spoilerEnvelope põe a mensagem dentro de `spoilerMessage`, como o WhatsApp
// Web faz (WAWebE2EProtoGenerator).
func spoilerEnvelope(msg *waE2E.Message) *waE2E.Message {
	return &waE2E.Message{SpoilerMessage: &waE2E.FutureProofMessage{Message: msg}}
}

// wrapSpoiler marca o texto ou a legenda com trechos ocultos (`||trecho||`) e
// envolve a mensagem em `spoilerMessage`. Mensagem sem texto longo nem legenda
// volta como veio.
func wrapSpoiler(msg *waE2E.Message) *waE2E.Message {
	if !markSpoiler(msg) {
		return msg
	}
	return spoilerEnvelope(msg)
}

// validateMemberLabel aceita de 2 a 30 caracteres, ou vazio para remover.
func validateMemberLabel(label string) error {
	if label == "" {
		return nil
	}
	n := utf8.RuneCountInString(label)
	if n < memberLabelMinRunes || n > memberLabelMaxRunes {
		return fmt.Errorf("Label must have from %d to %d characters", memberLabelMinRunes, memberLabelMaxRunes)
	}
	return nil
}

// buildMemberLabelMessage monta a mudança da etiqueta da própria conta. O
// hypermeow põe `<meta appdata="member_tag" tag_reason>` ao enviar.
func buildMemberLabelMessage(label string, now time.Time) (*waE2E.Message, error) {
	if err := validateMemberLabel(label); err != nil {
		return nil, err
	}
	kind := waE2E.ProtocolMessage_GROUP_MEMBER_LABEL_CHANGE
	return &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{
		Type: &kind,
		MemberLabel: &waE2E.MemberLabel{
			Label:          proto.String(label),
			LabelTimestamp: proto.Int64(now.Unix()),
		},
	}}, nil
}

// lidRecipient aceita só um LID: pedir ou compartilhar o número só faz sentido
// com um contato que ainda não o mostra. O dispositivo é descartado, porque o
// pedido vai à conta.
func lidRecipient(phone string) (types.JID, error) {
	jid, err := types.ParseJID(phone)
	if err != nil || jid.Server != types.HiddenUserServer || jid.User == "" {
		return types.EmptyJID, errors.New("Phone must be a LID (…@lid)")
	}
	return types.NewJID(jid.User, types.HiddenUserServer), nil
}

func buildRequestPhoneMessage(ci *waE2E.ContextInfo) *waE2E.Message {
	return whatsmeow.BuildRequestPhoneNumberMessage(ci)
}

func buildSharePhoneMessage() *waE2E.Message {
	msg := whatsmeow.BuildSharePhoneNumberMessage()
	msg.MessageContextInfo = &waE2E.MessageContextInfo{MessageSecret: random.Bytes(32)}
	return msg
}

// sharedPhonePayload devolve `{lid, pn}` quando a mensagem é o compartilhamento
// do número (`protocolMessage` tipo 11) de um contato LID cujo número se conhece.
// O número vem do endereço alternativo da mensagem, ou do mapa LID-telefone.
func sharedPhonePayload(info types.MessageInfo, msg *waE2E.Message, pnForLID func(types.JID) (types.JID, bool)) map[string]interface{} {
	if msg.GetProtocolMessage().GetType() != waE2E.ProtocolMessage_SHARE_PHONE_NUMBER {
		return nil
	}
	sender := info.Sender
	if sender.Server != types.HiddenUserServer || sender.User == "" {
		return nil
	}
	lid := types.NewJID(sender.User, types.HiddenUserServer)
	var pn types.JID
	if info.SenderAlt.Server == types.DefaultUserServer && info.SenderAlt.User != "" {
		pn = info.SenderAlt
	} else if pnForLID != nil {
		if found, ok := pnForLID(lid); ok && found.Server == types.DefaultUserServer && found.User != "" {
			pn = found
		}
	}
	if pn.User == "" {
		return nil
	}
	return map[string]interface{}{"lid": lid.String(), "pn": pn.User}
}

// redactSharedPhoneForLog devolve o JSON do evento sem o telefone do contato
// que compartilhou o número, para o log de depuração do webhook. Eventos sem
// `sharedPhone` voltam como vieram.
func redactSharedPhoneForLog(jsonData []byte) string {
	if !bytes.Contains(jsonData, []byte(`"sharedPhone"`)) {
		return string(jsonData)
	}
	var event map[string]interface{}
	if err := json.Unmarshal(jsonData, &event); err != nil {
		return "[evento com telefone compartilhado omitido]"
	}
	if shared, ok := event["sharedPhone"].(map[string]interface{}); ok {
		shared["pn"] = "[omitido]"
	}
	redacted, err := json.Marshal(event)
	if err != nil {
		return "[evento com telefone compartilhado omitido]"
	}
	return string(redacted)
}

// SetGroupMemberLabel define ou remove a etiqueta da própria conta num grupo.
func (s *server) SetGroupMemberLabel() http.HandlerFunc {
	type labelStruct struct {
		GroupJID string
		Label    string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t labelStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		group, ok := parseJID(t.GroupJID)
		if !ok || group.Server != types.GroupServer {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Group JID"))
			return
		}
		msg, err := buildMemberLabelMessage(t.Label, time.Now())
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msgid := client.GenerateMessageID()
		if _, err := client.SendMessage(r.Context(), group, msg, whatsmeow.SendRequestExtra{ID: msgid}); err != nil {
			log.Error().Err(err).Msg("failed to set group member label")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to set group member label: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Group member label updated successfully", "Id": msgid})
	}
}

// sendPhoneNumberMessage é o corpo comum de `request-phone` e `share-phone`.
func (s *server) sendPhoneNumberMessage(build func(*waE2E.ContextInfo) *waE2E.Message, sentLog string) http.HandlerFunc {
	type phoneStruct struct {
		Phone         string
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
		var t phoneStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		recipient, err := lidRecipient(t.Phone)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg := build(composeContextInfo(&t.ContextInfo, t.QuotedMessage))
		msgid := t.Id
		if msgid == "" {
			msgid = client.GenerateMessageID()
		}
		resp, err := client.SendMessage(r.Context(), recipient, msg, whatsmeow.SendRequestExtra{ID: msgid})
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending message: %w", err))
			return
		}
		log.Info().Str("id", msgid).Msg(sentLog)
		s.respondJSON(w, r, map[string]interface{}{"Details": "Sent", "Timestamp": resp.Timestamp.Unix(), "Id": msgid})
	}
}

// SendRequestPhone pede ao contato LID que compartilhe o número.
func (s *server) SendRequestPhone() http.HandlerFunc {
	return s.sendPhoneNumberMessage(buildRequestPhoneMessage, "Phone number request sent")
}

// SendSharePhone compartilha o número da conta com o contato LID.
func (s *server) SendSharePhone() http.HandlerFunc {
	return s.sendPhoneNumberMessage(func(*waE2E.ContextInfo) *waE2E.Message { return buildSharePhoneMessage() }, "Phone number shared")
}

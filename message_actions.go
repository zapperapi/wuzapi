package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/proto/waCommon"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Ações sobre mensagens e conversas da spec 033 (US2, R8): fixar, manter,
// favoritar e marcar a conversa como lida ou não lida. O manager confere
// permissões e prazos; aqui só se monta o protocolo.

// Durações de fixação que o WhatsApp Web oferece, em segundos: 24 h, 7 d e 30 d.
var pinDurationsSeconds = map[uint32]bool{86400: true, 604800: true, 2592000: true}

// actionMessageKey monta a chave da mensagem-alvo. Em grupo, a mensagem alheia
// exige o participante; em conversa individual o participante é ignorado.
func actionMessageKey(chat types.JID, participant, id string, fromMe bool) (*waCommon.MessageKey, error) {
	if id == "" {
		return nil, errors.New("missing Id in Payload")
	}
	key := &waCommon.MessageKey{
		FromMe:    proto.Bool(fromMe),
		ID:        proto.String(id),
		RemoteJID: proto.String(chat.String()),
	}
	if chat.Server == types.GroupServer && !fromMe {
		if participant == "" {
			return nil, errors.New("missing Participant for a group message from someone else")
		}
		key.Participant = proto.String(participant)
	}
	return key, nil
}

// buildPinMessage monta `pinInChatMessage`. A duração vai em
// `messageContextInfo.messageAddOnDurationInSecs` e só existe ao fixar.
func buildPinMessage(key *waCommon.MessageKey, pin bool, durationSeconds uint32, now time.Time) (*waE2E.Message, error) {
	msg := &waE2E.Message{PinInChatMessage: &waE2E.PinInChatMessage{
		Key:               key,
		Type:              waE2E.PinInChatMessage_UNPIN_FOR_ALL.Enum(),
		SenderTimestampMS: proto.Int64(now.UnixMilli()),
	}}
	if !pin {
		return msg, nil
	}
	if !pinDurationsSeconds[durationSeconds] {
		return nil, errors.New("Duration must be 86400, 604800 or 2592000 seconds")
	}
	msg.PinInChatMessage.Type = waE2E.PinInChatMessage_PIN_FOR_ALL.Enum()
	msg.MessageContextInfo = &waE2E.MessageContextInfo{MessageAddOnDurationInSecs: proto.Uint32(durationSeconds)}
	return msg, nil
}

// buildKeepMessage monta `keepInChatMessage` (manter em conversa temporária).
func buildKeepMessage(key *waCommon.MessageKey, keep bool, now time.Time) *waE2E.Message {
	keepType := waE2E.KeepType_KEEP_FOR_ALL
	if !keep {
		keepType = waE2E.KeepType_UNDO_KEEP_FOR_ALL
	}
	return &waE2E.Message{KeepInChatMessage: &waE2E.KeepInChatMessage{
		Key:         key,
		KeepType:    keepType.Enum(),
		TimestampMS: proto.Int64(now.UnixMilli()),
	}}
}

// buildStarPatch monta o patch de app state de favoritar. O remetente só conta
// em grupo, para mensagem alheia; nos demais casos o índice leva "0".
func buildStarPatch(chat types.JID, participant, id string, fromMe, starred bool) (appstate.PatchInfo, error) {
	if id == "" {
		return appstate.PatchInfo{}, errors.New("missing Id in Payload")
	}
	sender := chat
	if chat.Server == types.GroupServer && !fromMe {
		if participant == "" {
			return appstate.PatchInfo{}, errors.New("missing Participant for a group message from someone else")
		}
		parsed, err := types.ParseJID(participant)
		if err != nil {
			return appstate.PatchInfo{}, errors.New("could not parse Participant")
		}
		sender = parsed
	}
	return appstate.BuildStar(chat, sender, id, fromMe, starred), nil
}

// buildReadPatch monta o patch de marcar a conversa como lida ou não lida.
func buildReadPatch(chat types.JID, read bool) appstate.PatchInfo {
	return appstate.BuildMarkChatAsRead(chat, read, time.Time{}, nil)
}

// revokeSender devolve o remetente da mensagem a apagar: vazio é a própria
// mensagem; com valor, a mensagem de outro participante (admin de grupo).
func revokeSender(participant string) (types.JID, error) {
	if participant == "" {
		return types.EmptyJID, nil
	}
	jid, err := types.ParseJID(participant)
	if err != nil {
		return types.EmptyJID, errors.New("could not parse Participant")
	}
	return jid, nil
}

// buildCaptionEdit monta o conteúdo da edição de legenda de mídia.
func buildCaptionEdit(mediaType, caption string) (*waE2E.Message, error) {
	switch mediaType {
	case "image":
		return &waE2E.Message{ImageMessage: &waE2E.ImageMessage{Caption: proto.String(caption)}}, nil
	case "video":
		return &waE2E.Message{VideoMessage: &waE2E.VideoMessage{Caption: proto.String(caption)}}, nil
	case "document":
		return &waE2E.Message{DocumentWithCaptionMessage: &waE2E.FutureProofMessage{
			Message: &waE2E.Message{DocumentMessage: &waE2E.DocumentMessage{Caption: proto.String(caption)}},
		}}, nil
	}
	return nil, errors.New("MediaType must be image, video or document")
}

// messageActionRequest é o corpo comum de pin, keep e star.
type messageActionRequest struct {
	Phone       string
	Id          string
	FromMe      bool
	Participant string
	Pin         bool
	Duration    uint32
	Keep        bool
	Starred     bool
}

func (s *server) decodeMessageAction(w http.ResponseWriter, r *http.Request) (*whatsmeow.Client, messageActionRequest, types.JID, bool) {
	txtid := r.Context().Value("userinfo").(Values).Get("Id")
	client := clientManager.GetWhatsmeowClient(txtid)
	if client == nil {
		s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
		return nil, messageActionRequest{}, types.JID{}, false
	}
	var t messageActionRequest
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
		return nil, t, types.JID{}, false
	}
	if t.Phone == "" {
		s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
		return nil, t, types.JID{}, false
	}
	chat, ok := parseJID(t.Phone)
	if !ok {
		s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Phone"))
		return nil, t, types.JID{}, false
	}
	return client, t, chat, true
}

func (s *server) respondSent(w http.ResponseWriter, r *http.Request, details, id string, ts time.Time) {
	body, err := json.Marshal(map[string]interface{}{"Details": details, "Timestamp": ts.Unix(), "Id": id})
	if err != nil {
		s.Respond(w, r, http.StatusInternalServerError, err)
		return
	}
	s.Respond(w, r, http.StatusOK, string(body))
}

// PinMessage: POST /chat/message/pin.
func (s *server) PinMessage() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, t, chat, ok := s.decodeMessageAction(w, r)
		if !ok {
			return
		}
		key, err := actionMessageKey(chat, t.Participant, t.Id, t.FromMe)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg, err := buildPinMessage(key, t.Pin, t.Duration, time.Now())
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		resp, err := client.SendMessage(context.Background(), chat, msg)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending pin: %w", err))
			return
		}
		log.Info().Str("id", t.Id).Bool("pin", t.Pin).Msg("Message pin sent")
		s.respondSent(w, r, "Sent", t.Id, resp.Timestamp)
	}
}

// KeepMessage: POST /chat/message/keep.
func (s *server) KeepMessage() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, t, chat, ok := s.decodeMessageAction(w, r)
		if !ok {
			return
		}
		key, err := actionMessageKey(chat, t.Participant, t.Id, t.FromMe)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		resp, err := client.SendMessage(context.Background(), chat, buildKeepMessage(key, t.Keep, time.Now()))
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending keep: %w", err))
			return
		}
		log.Info().Str("id", t.Id).Bool("keep", t.Keep).Msg("Message keep sent")
		s.respondSent(w, r, "Sent", t.Id, resp.Timestamp)
	}
}

// StarMessage: POST /chat/message/star.
func (s *server) StarMessage() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, t, chat, ok := s.decodeMessageAction(w, r)
		if !ok {
			return
		}
		patch, err := buildStarPatch(chat, t.Participant, t.Id, t.FromMe, t.Starred)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := client.SendAppState(ctx, patch); err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to star message: %w", err))
			return
		}
		s.respondSent(w, r, "Sent", t.Id, time.Now())
	}
}

// MarkChatAsRead: POST /chat/read. Marca a conversa inteira como lida ou não
// lida, como o menu do aplicativo. Não se confunde com /chat/markread, que
// envia recibos de leitura de mensagens.
func (s *server) MarkChatAsRead() http.HandlerFunc {
	type readStruct struct {
		Phone string
		Read  bool
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t readStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		chat, ok := parseJID(t.Phone)
		if !ok {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Phone"))
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := client.SendAppState(ctx, buildReadPatch(chat, t.Read)); err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to mark chat: %w", err))
			return
		}
		s.respondSent(w, r, "Sent", "", time.Now())
	}
}

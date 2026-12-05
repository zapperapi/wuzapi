package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Convite de grupo como mensagem (spec 033, R6): `groupInviteMessage` com o
// código, a validade e o nome. A miniatura chega pronta do media-processor.

// groupInviteValidity é a validade do convite quando o corpo não informa uma.
// O WhatsApp Web usa 3 dias; o spike S5 confirma no aparelho.
const groupInviteValidity = 3 * 24 * time.Hour

type groupInviteInput struct {
	GroupJID       string
	Code           string
	GroupName      string
	Caption        string
	Thumbnail      []byte
	ExpirationUnix int64
}

// inviteCodeFromLink extrai o código de `https://chat.whatsapp.com/<código>`.
func inviteCodeFromLink(link string) (string, error) {
	code := strings.TrimPrefix(strings.TrimSpace(link), whatsmeow.InviteLinkPrefix)
	if i := strings.IndexAny(code, "?#"); i >= 0 {
		code = code[:i]
	}
	if code == "" {
		return "", errors.New("empty group invite code")
	}
	return code, nil
}

func validateGroupInviteInput(groupJID string) error {
	jid, err := types.ParseJID(groupJID)
	if err != nil || jid.Server != types.GroupServer {
		return errors.New("GroupJID must be a group JID")
	}
	return nil
}

func buildGroupInvite(in groupInviteInput, now time.Time, ci *waE2E.ContextInfo) *waE2E.Message {
	expiration := in.ExpirationUnix
	if expiration == 0 {
		expiration = now.Add(groupInviteValidity).Unix()
	}
	gi := &waE2E.GroupInviteMessage{
		GroupJID:         proto.String(in.GroupJID),
		InviteCode:       proto.String(in.Code),
		InviteExpiration: proto.Int64(expiration),
		GroupName:        proto.String(in.GroupName),
		JPEGThumbnail:    in.Thumbnail,
		ContextInfo:      ci,
	}
	if in.Caption != "" {
		gi.Caption = proto.String(in.Caption)
	}
	return &waE2E.Message{GroupInviteMessage: gi}
}

// SendGroupInvite: POST /chat/send/group-invite.
func (s *server) SendGroupInvite() http.HandlerFunc {
	type inviteStruct struct {
		Phone          string
		Id             string
		GroupJID       string
		Caption        string
		Thumbnail      []byte // JPEG pronto; sem ele o convite sai sem miniatura
		ExpirationUnix int64  `json:"Expiration,omitempty"`
		ContextInfo    waE2E.ContextInfo
		QuotedMessage  *waE2E.Message `json:"QuotedMessage,omitempty"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}

		var t inviteStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		if err := validateGroupInviteInput(t.GroupJID); err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		groupJID, _ := types.ParseJID(t.GroupJID)

		// O código e o nome saem do próprio grupo: o manager já conferiu que a
		// conta é administradora (R8), e o servidor recusa se não for.
		link, err := client.GetGroupInviteLink(r.Context(), groupJID, false)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get group invite link: %w", err))
			return
		}
		code, err := inviteCodeFromLink(link)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, err)
			return
		}
		info, err := client.GetGroupInfo(r.Context(), groupJID)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get group info: %w", err))
			return
		}

		msg := buildGroupInvite(groupInviteInput{
			GroupJID:       t.GroupJID,
			Code:           code,
			GroupName:      info.Name,
			Caption:        t.Caption,
			Thumbnail:      t.Thumbnail,
			ExpirationUnix: t.ExpirationUnix,
		}, time.Now(), composeContextInfo(&t.ContextInfo, t.QuotedMessage))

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
			s.saveOutgoingMessageToHistory(txtid, recipient.String(), msgid, "group_invite", info.Name, "", historyLimit)
		}
		token := r.Context().Value("userinfo").(Values).Get("Token")
		s.publishSentMessageEvent(token, txtid, txtid, recipient, msgid, msg, resp.Timestamp)

		log.Info().Str("id", msgid).Msg("Group invite sent")
		body, _ := json.Marshal(map[string]interface{}{"Details": "Sent", "Timestamp": resp.Timestamp.Unix(), "Id": msgid})
		s.Respond(w, r, http.StatusOK, string(body))
	}
}

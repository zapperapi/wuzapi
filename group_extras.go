package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
)

// Spec 033, US4: modo de adicionar membros e aceite de convite recebido.
// O manager confere permissão de admin; aqui só se valida o formato e se fala
// com o protocolo.

// parseMemberAddMode aceita só os dois valores do protocolo.
func parseMemberAddMode(raw string) (types.GroupMemberAddMode, error) {
	switch mode := types.GroupMemberAddMode(raw); mode {
	case types.GroupMemberAddModeAdmin, types.GroupMemberAddModeAllMember:
		return mode, nil
	}
	return "", errors.New("invalid Mode in Payload, must be admin_add or all_member_add")
}

type acceptInviteInput struct {
	GroupJID string
	Code     string
	// Expiration é Unix em segundos, como veio na mensagem de convite.
	Expiration int64
	Inviter    string
}

// parseAcceptInvite valida os campos do convite e devolve o grupo e quem convidou.
func parseAcceptInvite(in acceptInviteInput) (group, inviter types.JID, err error) {
	if in.GroupJID == "" {
		return group, inviter, errors.New("missing GroupJID in Payload")
	}
	group, ok := parseJID(in.GroupJID)
	if !ok || group.Server != types.GroupServer {
		return group, inviter, errors.New("could not parse Group JID")
	}
	if strings.TrimSpace(in.Code) == "" {
		return group, inviter, errors.New("missing Code in Payload")
	}
	if in.Expiration <= 0 {
		return group, inviter, errors.New("missing Expiration in Payload")
	}
	if in.Inviter == "" {
		return group, inviter, errors.New("missing Inviter in Payload")
	}
	inviter, ok = parseJID(in.Inviter)
	if !ok || inviter.User == "" || (inviter.Server != types.DefaultUserServer && inviter.Server != types.HiddenUserServer) {
		return group, inviter, errors.New("could not parse Inviter JID")
	}
	return group, inviter, nil
}

// isGroupMember diz se alguma das identidades da conta (número ou LID) está
// entre os participantes do grupo.
func isGroupMember(info *types.GroupInfo, own ...types.JID) bool {
	if info == nil {
		return false
	}
	for _, p := range info.Participants {
		for _, id := range own {
			if id.User == "" {
				continue
			}
			if p.JID.User == id.User || p.LID.User == id.User || p.PhoneNumber.User == id.User {
				return true
			}
		}
	}
	return false
}

// SetGroupMemberAddMode define quem pode adicionar membros ao grupo.
func (s *server) SetGroupMemberAddMode() http.HandlerFunc {
	type memberAddModeStruct struct {
		GroupJID string
		Mode     string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t memberAddModeStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		group, ok := parseJID(t.GroupJID)
		if !ok || group.Server != types.GroupServer {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Group JID"))
			return
		}
		mode, err := parseMemberAddMode(t.Mode)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SetGroupMemberAddMode(r.Context(), group, mode); err != nil {
			log.Error().Err(err).Msg("failed to set group member add mode")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to set group member add mode: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Group member add mode updated successfully"})
	}
}

// GroupAcceptInvite entra no grupo a partir da mensagem de convite recebida. O
// convite de link usa /group/join.
func (s *server) GroupAcceptInvite() http.HandlerFunc {
	type acceptInviteStruct struct {
		GroupJID   string
		Code       string
		Expiration int64
		Inviter    string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t acceptInviteStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		group, inviter, err := parseAcceptInvite(acceptInviteInput(t))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.JoinGroupWithInvite(r.Context(), group, inviter, strings.TrimSpace(t.Code), t.Expiration); err != nil {
			log.Error().Err(err).Msg("failed to accept group invite")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to accept group invite: %w", err))
			return
		}
		// O servidor não diz se o grupo exige aprovação. Quem entrou aparece entre
		// os participantes; quem ficou na fila de pedidos não lê o grupo.
		pending := true
		if info, err := client.GetGroupInfo(r.Context(), group); err == nil && client.Store != nil {
			var ownNumber, ownLID types.JID
			if client.Store.ID != nil {
				ownNumber = client.Store.ID.ToNonAD()
			}
			ownLID = client.Store.LID.ToNonAD()
			pending = !isGroupMember(info, ownNumber, ownLID)
		}
		s.respondJSON(w, r, map[string]interface{}{
			"Details":         "Group invite accepted",
			"JID":             group.String(),
			"PendingApproval": pending,
		})
	}
}

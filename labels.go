package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/types"
	"github.com/polymorfa/hypermeow/types/events"
	"github.com/rs/zerolog/log"
)

// Spec 033, US5 (R11): etiquetas de conta Business. A escrita é um patch de
// app-state na coleção `regular`. O manager escolhe o id novo, confere os
// limites e guarda a cópia; aqui se valida o formato e se monta o patch.

const labelNameMaxLength = 100

// validLabelColor aceita o índice da paleta nova: de 1 a 9 e de 11 a 21. Os
// índices 0 e 10 são reservados (WAWebLabelPillColors).
func validLabelColor(color int32) bool {
	return (color >= 1 && color <= 9) || (color >= 11 && color <= 21)
}

// validNumericID aceita o id de etiqueta ou de resposta rápida: só dígitos.
func validNumericID(id string) bool {
	if id == "" {
		return false
	}
	_, err := strconv.ParseUint(id, 10, 64)
	return err == nil
}

type labelEditInput struct {
	ID      string
	Name    string
	Color   int32
	Deleted bool
}

func buildLabelEditPatch(in labelEditInput) (appstate.PatchInfo, error) {
	if !validNumericID(in.ID) {
		return appstate.PatchInfo{}, errors.New("invalid ID in Payload")
	}
	if in.Deleted {
		return appstate.BuildLabelEdit(in.ID, in.Name, in.Color, true), nil
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return appstate.PatchInfo{}, errors.New("missing Name in Payload")
	}
	if utf8.RuneCountInString(name) > labelNameMaxLength {
		return appstate.PatchInfo{}, fmt.Errorf("Name must have at most %d characters", labelNameMaxLength)
	}
	if !validLabelColor(in.Color) {
		return appstate.PatchInfo{}, errors.New("Color must be from 1 to 9 or from 11 to 21")
	}
	return appstate.BuildLabelEdit(in.ID, name, in.Color, false), nil
}

func buildLabelChatPatch(chat types.JID, labelID string, labeled bool) (appstate.PatchInfo, error) {
	if !validNumericID(labelID) {
		return appstate.PatchInfo{}, errors.New("invalid ID in Payload")
	}
	if chat.IsEmpty() {
		return appstate.PatchInfo{}, errors.New("missing Phone in Payload")
	}
	return appstate.BuildLabelChat(chat, labelID, labeled), nil
}

// isBusinessDevice diz se o aparelho pareado é WhatsApp Business: a plataforma
// do pareamento é `smba` (Android) ou `smbi` (iOS), e o nome comercial só
// existe em conta Business.
func isBusinessDevice(platform, businessName string) bool {
	switch platform {
	case "smba", "smbi":
		return true
	}
	return strings.TrimSpace(businessName) != ""
}

// markFullSync acrescenta `fromFullSync` ao webhook dos eventos que vieram da
// sincronização completa. O manager os aplica na cópia sem publicar.
func markFullSync(postmap map[string]interface{}, evt interface{}) {
	if appStateFromFullSync(evt) {
		postmap["fromFullSync"] = true
	}
}

// publishAppStateSyncComplete: só a coleção `regular` guarda etiquetas e
// respostas rápidas, e é o fim dela que fecha a reconstrução da cópia.
func publishAppStateSyncComplete(evt *events.AppStateSyncComplete) bool {
	return evt.Name == appstate.WAPatchRegular
}

// EditLabel cria, renomeia, muda a cor ou apaga uma etiqueta.
func (s *server) EditLabel() http.HandlerFunc {
	type labelEditStruct struct {
		ID      string
		Name    string
		Color   int32
		Deleted bool
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil || client.Store == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		if !isBusinessDevice(client.Store.Platform, client.Store.BusinessName) {
			s.Respond(w, r, http.StatusUnprocessableEntity, errors.New("business account required"))
			return
		}
		var t labelEditStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		patch, err := buildLabelEditPatch(labelEditInput(t))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SendAppState(r.Context(), patch); err != nil {
			log.Error().Err(err).Msg("failed to send label edit")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to edit label: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Label updated", "ID": t.ID})
	}
}

// LabelChat põe ou tira uma etiqueta de uma conversa.
func (s *server) LabelChat() http.HandlerFunc {
	type labelChatStruct struct {
		ID      string
		Phone   string
		Labeled bool
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil || client.Store == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		if !isBusinessDevice(client.Store.Platform, client.Store.BusinessName) {
			s.Respond(w, r, http.StatusUnprocessableEntity, errors.New("business account required"))
			return
		}
		var t labelChatStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		chat, ok := parseJID(t.Phone)
		if !ok {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Phone"))
			return
		}
		patch, err := buildLabelChatPatch(chat, t.ID, t.Labeled)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SendAppState(r.Context(), patch); err != nil {
			log.Error().Err(err).Msg("failed to send label chat")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to label chat: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Chat label updated"})
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/polymorfa/hypermeow/appstate"
	"github.com/rs/zerolog/log"
)

// Spec 033, US5 (R11): respostas rápidas de conta Business, por app-state na
// coleção `regular`. O manager escolhe o id novo, garante o atalho único e
// guarda a cópia.

const (
	quickReplyShortcutMaxLength = 25
	quickReplyMessageMaxLength  = 4096
)

type quickReplyInput struct {
	ID       string
	Shortcut string
	Message  string
	Keywords []string
	Deleted  bool
}

// validQuickReplyShortcut: de 1 a 25 caracteres, só letras e dígitos.
func validQuickReplyShortcut(shortcut string) bool {
	n := utf8.RuneCountInString(shortcut)
	if n < 1 || n > quickReplyShortcutMaxLength {
		return false
	}
	for _, r := range shortcut {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func buildQuickReplyPatch(in quickReplyInput) (appstate.PatchInfo, error) {
	if !validNumericID(in.ID) {
		return appstate.PatchInfo{}, errors.New("invalid ID in Payload")
	}
	if in.Deleted {
		return appstate.BuildQuickReplyDelete(in.ID), nil
	}
	if !validQuickReplyShortcut(in.Shortcut) {
		return appstate.PatchInfo{}, fmt.Errorf("Shortcut must have from 1 to %d letters or digits", quickReplyShortcutMaxLength)
	}
	message := strings.TrimSpace(in.Message)
	if message == "" {
		return appstate.PatchInfo{}, errors.New("missing Message in Payload")
	}
	if utf8.RuneCountInString(message) > quickReplyMessageMaxLength {
		return appstate.PatchInfo{}, fmt.Errorf("Message must have at most %d characters", quickReplyMessageMaxLength)
	}
	keywords := make([]string, 0, len(in.Keywords))
	for _, keyword := range in.Keywords {
		if keyword = strings.TrimSpace(keyword); keyword != "" {
			keywords = append(keywords, keyword)
		}
	}
	return appstate.BuildQuickReply(in.ID, in.Shortcut, message, keywords, 0), nil
}

// EditQuickReply cria, edita ou apaga uma resposta rápida.
func (s *server) EditQuickReply() http.HandlerFunc {
	type quickReplyStruct struct {
		ID       string
		Shortcut string
		Message  string
		Keywords []string
		Deleted  bool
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
		var t quickReplyStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		patch, err := buildQuickReplyPatch(quickReplyInput(t))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SendAppState(r.Context(), patch); err != nil {
			log.Error().Err(err).Msg("failed to send quick reply")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to edit quick reply: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Quick reply updated", "ID": t.ID})
	}
}

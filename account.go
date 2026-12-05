package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
)

// Spec 033, US6: dados da conta. O manager valida o contrato público e repete
// as leituras; aqui se confere o formato e se fala com o protocolo.

const (
	usernameMinLength = 3
	usernameMaxLength = 35
	pushNameMaxLength = 25
)

// parseResolveUsername tira o `@` e confere o tamanho do username (3 a 35) e a
// chave opcional (4 dígitos).
func parseResolveUsername(username, key string) (string, string, error) {
	username = strings.TrimPrefix(strings.TrimSpace(username), "@")
	if n := utf8.RuneCountInString(username); n < usernameMinLength || n > usernameMaxLength {
		return "", "", fmt.Errorf("Username must have from %d to %d characters", usernameMinLength, usernameMaxLength)
	}
	key = strings.TrimSpace(key)
	if key != "" {
		if len(key) != 4 {
			return "", "", errors.New("Key must have 4 digits")
		}
		for _, r := range key {
			if r < '0' || r > '9' {
				return "", "", errors.New("Key must have 4 digits")
			}
		}
	}
	return username, key, nil
}

// resolveUsernamePayload monta a resposta. `Phone` fica vazio quando a conta
// não expõe o número.
func resolveUsernamePayload(res types.UsernameResolution, phone types.JID) map[string]interface{} {
	lid := ""
	if !res.LID.IsEmpty() {
		lid = res.LID.String()
	}
	number := ""
	if !phone.IsEmpty() {
		number = phone.User
	}
	return map[string]interface{}{
		"KeyRequired": res.KeyRequired,
		"JID":         lid,
		"LID":         lid,
		"Phone":       number,
		"Username":    res.Username,
	}
}

// parsePushName confere o nome de perfil: de 1 a 25 caracteres.
func parsePushName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > pushNameMaxLength {
		return "", fmt.Errorf("Name must have from 1 to %d characters", pushNameMaxLength)
	}
	return name, nil
}

func buildPushNamePatch(name string) appstate.PatchInfo {
	return appstate.BuildSettingPushName(name)
}

func parseContactQRRevoke(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, errors.New("revoke must be true or false")
}

// statusPrivacyPayload traduz a lista padrão de quem recebe os status. A
// primeira marcada como padrão vale; sem marca, vale a primeira.
func statusPrivacyPayload(list []types.StatusPrivacy) (string, []string, error) {
	if len(list) == 0 {
		return "", nil, errors.New("status privacy list is empty")
	}
	chosen := list[0]
	for _, item := range list {
		if item.IsDefault {
			chosen = item
			break
		}
	}
	var audience string
	switch string(chosen.Type) {
	case "contacts":
		audience = "contacts"
	case "blacklist":
		audience = "contacts_except"
	case "whitelist":
		audience = "only_share_with"
	case "close_friends":
		audience = "close_friends"
	default:
		return "", nil, fmt.Errorf("unknown status privacy type %q", chosen.Type)
	}
	contacts := make([]string, 0, len(chosen.List))
	for _, jid := range chosen.List {
		contacts = append(contacts, jid.String())
	}
	return audience, contacts, nil
}

// parseDisappearingDuration aceita os valores do aplicativo: desligado, 24
// horas, 7 dias e 90 dias.
func parseDisappearingDuration(seconds int64) (time.Duration, error) {
	switch seconds {
	case 0, 86400, 604800, 7776000:
		return time.Duration(seconds) * time.Second, nil
	}
	return 0, errors.New("Duration must be 0, 86400, 604800 or 7776000")
}

// ResolveUsername devolve o LID de um username e, quando a conta expõe, o número.
func (s *server) ResolveUsername() http.HandlerFunc {
	type resolveStruct struct {
		Username string
		Key      string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t resolveStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		username, key, err := parseResolveUsername(t.Username, t.Key)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		res, err := client.ResolveUsername(r.Context(), username, key)
		if errors.Is(err, whatsmeow.ErrUsernameNotFound) {
			s.Respond(w, r, http.StatusNotFound, errors.New("username not found"))
			return
		}
		if err != nil {
			log.Error().Err(err).Msg("failed to resolve username")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to resolve username: %w", err))
			return
		}
		phone := types.EmptyJID
		if !res.LID.IsEmpty() && client.Store != nil && client.Store.LIDs != nil {
			if pn, err := client.Store.LIDs.GetPNForLID(r.Context(), res.LID); err == nil && !pn.IsEmpty() {
				phone = pn
			}
		}
		s.respondJSON(w, r, resolveUsernamePayload(res, phone))
	}
}

// SetPushName muda o nome de perfil da conta, que os contatos veem.
func (s *server) SetPushName() http.HandlerFunc {
	type pushNameStruct struct {
		Name string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil || client.Store == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t pushNameStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		name, err := parsePushName(t.Name)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SendAppState(r.Context(), buildPushNamePatch(name)); err != nil {
			log.Error().Err(err).Msg("failed to set push name")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to set push name: %w", err))
			return
		}
		// A presença leva o nome ao servidor; sem ela, os contatos continuam
		// vendo o nome anterior até a próxima conexão.
		client.Store.PushName = name
		if err := client.Store.Save(r.Context()); err != nil {
			log.Warn().Err(err).Msg("failed to save device store after push name change")
		}
		if err := client.SendPresence(r.Context(), types.PresenceAvailable); err != nil {
			log.Warn().Err(err).Msg("failed to send presence after push name change")
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Push name updated", "Name": name})
	}
}

// GetContactQR devolve o link de QR de contato; com revoke, gera um novo e o
// anterior deixa de funcionar.
func (s *server) GetContactQR() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		revoke, err := parseContactQRRevoke(r.URL.Query().Get("revoke"))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		code, err := client.GetContactQRLink(r.Context(), revoke)
		if err != nil {
			log.Error().Err(err).Msg("failed to get contact QR link")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get contact QR link: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{
			"Code": code,
			"Link": whatsmeow.ContactQRLinkPrefix + code,
		})
	}
}

// GetStatusPrivacy devolve quem recebe os status por padrão.
func (s *server) GetStatusPrivacy() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		list, err := client.GetStatusPrivacy(r.Context())
		if err != nil {
			log.Error().Err(err).Msg("failed to get status privacy")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get status privacy: %w", err))
			return
		}
		audience, contacts, err := statusPrivacyPayload(list)
		if err != nil {
			log.Error().Err(err).Msg("unexpected status privacy")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to read status privacy: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Audience": audience, "Contacts": contacts})
	}
}

// GetDefaultDisappearing lê o timer padrão de mensagens temporárias.
func (s *server) GetDefaultDisappearing() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		timer, err := client.GetDefaultDisappearingTimer(r.Context())
		if err != nil {
			log.Error().Err(err).Msg("failed to get default disappearing timer")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get default disappearing timer: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Duration": int64(timer / time.Second)})
	}
}

// SetDefaultDisappearing grava o timer padrão de mensagens temporárias.
func (s *server) SetDefaultDisappearing() http.HandlerFunc {
	type disappearingStruct struct {
		Duration int64
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t disappearingStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		timer, err := parseDisappearingDuration(t.Duration)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.SetDefaultDisappearingTimer(r.Context(), timer); err != nil {
			log.Error().Err(err).Msg("failed to set default disappearing timer")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to set default disappearing timer: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Default disappearing timer updated", "Duration": t.Duration})
	}
}

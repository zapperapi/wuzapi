package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
)

// Spec 033, US4: leituras de canal. O manager pagina por `before` e limita os
// valores; aqui se valida o formato e se monta a resposta.

const (
	newsletterMessagesDefaultCount = 20
	newsletterMessagesMaxCount     = 100
	newsletterViewedMaxIDs         = 255
)

// newsletterMessagesParams lê `count` (1 a 100, padrão 20) e `before` (id do
// servidor da mensagem mais antiga já vista; vazio é a página mais recente).
func newsletterMessagesParams(countRaw, beforeRaw string) (*whatsmeow.GetNewsletterMessagesParams, error) {
	params := &whatsmeow.GetNewsletterMessagesParams{Count: newsletterMessagesDefaultCount}
	if countRaw = strings.TrimSpace(countRaw); countRaw != "" {
		count, err := strconv.Atoi(countRaw)
		if err != nil || count < 1 || count > newsletterMessagesMaxCount {
			return nil, fmt.Errorf("count must be between 1 and %d", newsletterMessagesMaxCount)
		}
		params.Count = count
	}
	if beforeRaw = strings.TrimSpace(beforeRaw); beforeRaw != "" {
		before, err := strconv.Atoi(beforeRaw)
		if err != nil || before < 1 {
			return nil, errors.New("before must be a positive server id")
		}
		params.Before = before
	}
	return params, nil
}

type newsletterReactionItem struct {
	Emoji string
	Count int
}

type newsletterMessageItem struct {
	ServerID int
	ID       string
	// Timestamp é Unix, em segundos.
	Timestamp int64
	Message   *waE2E.Message
	Reactions []newsletterReactionItem
	Views     int
}

// newsletterMessagesPayload converte as mensagens do canal, mantendo a ordem em
// que vieram. As reações saem ordenadas por emoji para a resposta ser estável.
func newsletterMessagesPayload(msgs []*types.NewsletterMessage) []newsletterMessageItem {
	items := make([]newsletterMessageItem, 0, len(msgs))
	for _, msg := range msgs {
		if msg == nil {
			continue
		}
		reactions := make([]newsletterReactionItem, 0, len(msg.ReactionCounts))
		for emoji, count := range msg.ReactionCounts {
			reactions = append(reactions, newsletterReactionItem{Emoji: emoji, Count: count})
		}
		sort.Slice(reactions, func(i, j int) bool { return reactions[i].Emoji < reactions[j].Emoji })
		items = append(items, newsletterMessageItem{
			ServerID:  msg.MessageServerID,
			ID:        msg.MessageID,
			Timestamp: msg.Timestamp.Unix(),
			Message:   msg.Message,
			Reactions: reactions,
			Views:     msg.ViewsCount,
		})
	}
	return items
}

// parseViewedIDs confere a lista de ids de servidor marcados como vistos: de 1
// a 255, todos positivos.
func parseViewedIDs(ids []int) ([]types.MessageServerID, error) {
	if len(ids) == 0 {
		return nil, errors.New("missing ServerIDs in Payload")
	}
	if len(ids) > newsletterViewedMaxIDs {
		return nil, fmt.Errorf("ServerIDs accepts at most %d ids", newsletterViewedMaxIDs)
	}
	out := make([]types.MessageServerID, len(ids))
	for i, id := range ids {
		if id < 1 {
			return nil, errors.New("ServerIDs must be positive server ids")
		}
		out[i] = id
	}
	return out, nil
}

// liveUpdatesSeconds é a duração da inscrição, em segundos inteiros.
func liveUpdatesSeconds(d time.Duration) int64 {
	return int64(d / time.Second)
}

// GetNewsletterMessages lê mensagens antigas do canal.
func (s *server) GetNewsletterMessages() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		query := r.URL.Query()
		jid, ok := parseNewsletterJID(query.Get("jid"))
		if !ok {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Newsletter JID"))
			return
		}
		params, err := newsletterMessagesParams(query.Get("count"), query.Get("before"))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msgs, err := client.GetNewsletterMessages(r.Context(), jid, params)
		if err != nil {
			s.respondNewsletterError(w, r, "get newsletter messages", err)
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Messages": newsletterMessagesPayload(msgs)})
	}
}

// NewsletterViewed marca mensagens do canal como vistas, o que soma à contagem
// de visualizações.
func (s *server) NewsletterViewed() http.HandlerFunc {
	type viewedStruct struct {
		JID       string
		ServerIDs []int
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t viewedStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		jid, ok := parseNewsletterJID(t.JID)
		if !ok {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Newsletter JID"))
			return
		}
		ids, err := parseViewedIDs(t.ServerIDs)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.NewsletterMarkViewed(r.Context(), jid, ids); err != nil {
			s.respondNewsletterError(w, r, "mark newsletter messages as viewed", err)
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Newsletter messages marked as viewed"})
	}
}

// NewsletterLiveUpdates assina as contagens ao vivo do canal por um tempo que o
// servidor define.
func (s *server) NewsletterLiveUpdates() http.HandlerFunc {
	type liveUpdatesStruct struct {
		JID string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t liveUpdatesStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		jid, ok := parseNewsletterJID(t.JID)
		if !ok {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not parse Newsletter JID"))
			return
		}
		duration, err := client.NewsletterSubscribeLiveUpdates(r.Context(), jid)
		if err != nil {
			s.respondNewsletterError(w, r, "subscribe to newsletter live updates", err)
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Duration": liveUpdatesSeconds(duration)})
	}
}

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
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"go.mau.fi/util/random"
	"google.golang.org/protobuf/proto"
)

// Enquetes da spec 033 (US3, R9): múltipla, com prazo e anônima, voto e
// resultado. O manager confere limites e prazos; aqui só se monta o protocolo.

type pollInput struct {
	Name    string
	Options []string
	// Multiple permite escolher mais de uma opção.
	Multiple bool
	// EndTimeMs é o fim da votação, em milissegundos. Zero é sem prazo.
	EndTimeMs  int64
	HideVoters bool
}

// buildPollCreation escolhe a versão como o WhatsApp Web: com prazo ou voto
// anônimo sai V6; a escolha única sem esses campos sai V3, e a múltipla V1.
// `selectableOptionsCount` vale 1 na escolha única e 0 na múltipla. O
// `messageSecret` de 32 bytes vai sempre, porque é ele que cifra os votos.
func buildPollCreation(in pollInput, ci *waE2E.ContextInfo) (*waE2E.Message, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("missing Name in Payload")
	}
	if len(in.Options) < 2 {
		return nil, errors.New("at least 2 options are required")
	}
	if in.EndTimeMs < 0 {
		return nil, errors.New("EndTime must not be negative")
	}
	options := make([]*waE2E.PollCreationMessage_Option, len(in.Options))
	for i, name := range in.Options {
		if strings.TrimSpace(name) == "" {
			return nil, errors.New("poll options must not be empty")
		}
		options[i] = &waE2E.PollCreationMessage_Option{OptionName: proto.String(name)}
	}

	selectable := uint32(1)
	if in.Multiple {
		selectable = 0
	}
	poll := &waE2E.PollCreationMessage{
		Name:                   proto.String(in.Name),
		Options:                options,
		SelectableOptionsCount: proto.Uint32(selectable),
	}
	if ci != nil {
		poll.ContextInfo = proto.Clone(ci).(*waE2E.ContextInfo)
	}
	msg := &waE2E.Message{
		MessageContextInfo: &waE2E.MessageContextInfo{MessageSecret: random.Bytes(32)},
	}
	switch {
	case in.EndTimeMs > 0 || in.HideVoters:
		if in.EndTimeMs > 0 {
			poll.EndTime = proto.Int64(in.EndTimeMs)
		}
		if in.HideVoters {
			poll.HideParticipantName = proto.Bool(true)
		}
		msg.PollCreationMessageV6 = poll
	case !in.Multiple:
		msg.PollCreationMessageV3 = poll
	default:
		msg.PollCreationMessage = poll
	}
	return msg, nil
}

// pollVoteInfo monta o MessageInfo da enquete, que o hypermeow usa para achar o
// segredo e cifrar o voto. O autor é a própria conta quando a enquete é dela;
// numa conversa individual é o contato; num grupo, quem a enviou.
func pollVoteInfo(chat types.JID, pollID, pollSender string, fromMe bool, own types.JID) (*types.MessageInfo, error) {
	if pollID == "" {
		return nil, errors.New("missing PollId in Payload")
	}
	var sender types.JID
	switch {
	case fromMe:
		sender = own.ToNonAD()
	case pollSender != "":
		parsed, ok := parseJID(pollSender)
		if !ok {
			return nil, errors.New("could not parse PollSender")
		}
		sender = parsed.ToNonAD()
	case chat.Server == types.GroupServer:
		return nil, errors.New("missing PollSender for a group poll from someone else")
	default:
		sender = chat
	}
	return &types.MessageInfo{
		MessageSource: types.MessageSource{
			Chat:     chat,
			Sender:   sender,
			IsFromMe: fromMe,
			IsGroup:  chat.Server == types.GroupServer,
		},
		ID: pollID,
	}, nil
}

// pollVoteStatus separa "a instância não conhece a enquete" (422, o manager
// responde POLL_NOT_FOUND) de falha de envio.
func pollVoteStatus(err error) int {
	if errors.Is(err, whatsmeow.ErrOriginalMessageSecretNotFound) {
		return http.StatusUnprocessableEntity
	}
	return http.StatusInternalServerError
}

type pollResultOption struct {
	Name  string
	Votes int64
}

// buildPollResult monta `pollResultSnapshotMessage`. As contagens vêm do
// integrador: o wuzapi não guarda votos.
func buildPollResult(name string, options []pollResultOption, ci *waE2E.ContextInfo) (*waE2E.Message, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("missing Name in Payload")
	}
	if len(options) < 2 {
		return nil, errors.New("at least 2 options are required")
	}
	votes := make([]*waE2E.PollResultSnapshotMessage_PollVote, len(options))
	for i, option := range options {
		if strings.TrimSpace(option.Name) == "" {
			return nil, errors.New("poll options must not be empty")
		}
		if option.Votes < 0 {
			return nil, errors.New("Votes must not be negative")
		}
		votes[i] = &waE2E.PollResultSnapshotMessage_PollVote{
			OptionName:      proto.String(option.Name),
			OptionVoteCount: proto.Int64(option.Votes),
		}
	}
	snapshot := &waE2E.PollResultSnapshotMessage{Name: proto.String(name), PollVotes: votes}
	if ci != nil {
		snapshot.ContextInfo = proto.Clone(ci).(*waE2E.ContextInfo)
	}
	return &waE2E.Message{PollResultSnapshotMessage: snapshot}, nil
}

// SendPollVote: POST /chat/send/poll/vote. `Options` vazio retira o voto.
func (s *server) SendPollVote() http.HandlerFunc {
	type voteStruct struct {
		Phone      string
		PollId     string
		PollSender string
		PollFromMe bool
		Options    []string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		var t voteStruct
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
		if client.Store == nil || client.Store.ID == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}
		info, err := pollVoteInfo(chat, t.PollId, t.PollSender, t.PollFromMe, *client.Store.ID)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		options := t.Options
		if options == nil {
			options = []string{}
		}
		vote, err := client.BuildPollVote(context.Background(), info, options)
		if err != nil {
			s.Respond(w, r, pollVoteStatus(err), fmt.Errorf("failed to build poll vote: %w", err))
			return
		}
		resp, err := client.SendMessage(context.Background(), chat, vote)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending poll vote: %w", err))
			return
		}
		log.Info().Str("poll", t.PollId).Int("options", len(options)).Msg("Poll vote sent")
		s.respondSent(w, r, "Sent", t.PollId, resp.Timestamp)
	}
}

// SendPollResult: POST /chat/send/poll/result.
func (s *server) SendPollResult() http.HandlerFunc {
	type optionStruct struct {
		Name  string
		Votes int64
	}
	type resultStruct struct {
		Phone         string
		Name          string
		Options       []optionStruct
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
		var t resultStruct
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
		options := make([]pollResultOption, len(t.Options))
		for i, option := range t.Options {
			options[i] = pollResultOption{Name: option.Name, Votes: option.Votes}
		}
		ci := composeContextInfo(&t.ContextInfo, t.QuotedMessage)
		msg, err := buildPollResult(t.Name, options, ci)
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
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending poll result: %w", err))
			return
		}
		log.Info().Str("id", msgid).Msg("Poll result sent")
		s.respondSent(w, r, "Sent", msgid, resp.Timestamp)
	}
}

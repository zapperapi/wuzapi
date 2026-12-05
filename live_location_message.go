package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Localização ao vivo da spec 033 (R7). O Web só exibe; nenhum módulo WAWeb
// monta o envio. O formato é o que o Web lê na recepção, e o spike S2 diz no
// aparelho qual das duas formas é aceita e como encerrar.

const (
	liveFormLiveMessage     = "live"     // liveLocationMessage
	liveFormLocationMessage = "location" // locationMessage com isLive
	liveLocationMaxSeconds  = 8 * 60 * 60
)

type liveLocationInput struct {
	Form      string
	Latitude  float64
	Longitude float64
	Caption   string
	Sequence  int64
}

func liveLocationDuration(seconds int) (time.Duration, error) {
	if seconds <= 0 || seconds > liveLocationMaxSeconds {
		return 0, fmt.Errorf("Duration must be between 1 and %d seconds", liveLocationMaxSeconds)
	}
	return time.Duration(seconds) * time.Second, nil
}

func buildLiveLocation(in liveLocationInput, ci *waE2E.ContextInfo) (*waE2E.Message, error) {
	if in.Latitude < -90 || in.Latitude > 90 {
		return nil, errors.New("Latitude must be between -90 and 90")
	}
	if in.Longitude < -180 || in.Longitude > 180 {
		return nil, errors.New("Longitude must be between -180 and 180")
	}
	if in.Sequence < 0 {
		return nil, errors.New("Sequence must not be negative")
	}

	switch in.Form {
	case "", liveFormLiveMessage:
		m := &waE2E.LiveLocationMessage{
			DegreesLatitude:  proto.Float64(in.Latitude),
			DegreesLongitude: proto.Float64(in.Longitude),
			SequenceNumber:   proto.Int64(in.Sequence),
			ContextInfo:      ci,
		}
		if in.Caption != "" {
			m.Caption = proto.String(in.Caption)
		}
		return &waE2E.Message{LiveLocationMessage: m}, nil
	case liveFormLocationMessage:
		m := &waE2E.LocationMessage{
			DegreesLatitude:  proto.Float64(in.Latitude),
			DegreesLongitude: proto.Float64(in.Longitude),
			IsLive:           proto.Bool(true),
			ContextInfo:      ci,
		}
		if in.Caption != "" {
			m.Comment = proto.String(in.Caption)
		}
		return &waE2E.Message{LocationMessage: m}, nil
	}
	return nil, fmt.Errorf("unknown Form %q, use %q or %q", in.Form, liveFormLiveMessage, liveFormLocationMessage)
}

// SendLiveLocation: POST /chat/send/live-location. Com `Id`, o envio usa esse
// id (atualização); a ordem das atualizações vem de `Sequence`.
func (s *server) SendLiveLocation() http.HandlerFunc {
	type liveStruct struct {
		Phone         string
		Id            string
		Form          string
		Latitude      float64
		Longitude     float64
		Duration      int // segundos
		Caption       string
		Sequence      int64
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

		var t liveStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		duration, err := liveLocationDuration(t.Duration)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg, err := buildLiveLocation(liveLocationInput{
			Form: t.Form, Latitude: t.Latitude, Longitude: t.Longitude, Caption: t.Caption, Sequence: t.Sequence,
		}, composeContextInfo(&t.ContextInfo, t.QuotedMessage))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}

		msgid := t.Id
		if msgid == "" {
			msgid = client.GenerateMessageID()
		}
		resp, err := client.SendMessage(context.Background(), recipient, msg, whatsmeow.SendRequestExtra{ID: msgid, LiveLocationDuration: duration})
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending message: %w", err))
			return
		}

		historyLimit, _ := strconv.Atoi(r.Context().Value("userinfo").(Values).Get("History"))
		if historyLimit > 0 {
			s.saveOutgoingMessageToHistory(txtid, recipient.String(), msgid, "live_location", t.Caption, "", historyLimit)
		}
		token := r.Context().Value("userinfo").(Values).Get("Token")
		s.publishSentMessageEvent(token, txtid, txtid, recipient, msgid, msg, resp.Timestamp)

		log.Info().Str("id", msgid).Msg("Live location sent")
		body, _ := json.Marshal(map[string]interface{}{"Details": "Sent", "Timestamp": resp.Timestamp.Unix(), "Id": msgid})
		s.Respond(w, r, http.StatusOK, string(body))
	}
}

// StopLiveLocation: POST /chat/send/live-location/stop.
//
// O formato do encerramento não está no bundle do Web; o spike S2 o descobre
// no aparelho (research R7). Até lá a rota responde 501, em vez de enviar um
// formato que ninguém confirmou.
func (s *server) StopLiveLocation() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.Respond(w, r, http.StatusNotImplemented, errors.New("stopping a live location depends on the S2 spike"))
	}
}

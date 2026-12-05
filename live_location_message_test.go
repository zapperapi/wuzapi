package main

import (
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

// Localização ao vivo da spec 033 (R7). O formato exato depende do spike S2,
// por isso o builder aceita as duas formas.

func TestBuildLiveLocation_FormaLiveLocationMessage(t *testing.T) {
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}
	msg, err := buildLiveLocation(liveLocationInput{
		Form: liveFormLiveMessage, Latitude: -23.55, Longitude: -46.63, Caption: "Chego já", Sequence: 3,
	}, ci)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	m := msg.GetLiveLocationMessage()
	if m == nil {
		t.Fatalf("esperava liveLocationMessage")
	}
	if m.GetDegreesLatitude() != -23.55 || m.GetDegreesLongitude() != -46.63 {
		t.Errorf("coordenadas erradas")
	}
	if m.GetCaption() != "Chego já" || m.GetSequenceNumber() != 3 {
		t.Errorf("legenda/sequência erradas: %+v", m)
	}
	if m.GetContextInfo().GetStanzaID() != "Q1" {
		t.Errorf("contexto ausente")
	}
}

func TestBuildLiveLocation_FormaLocationMessage(t *testing.T) {
	msg, err := buildLiveLocation(liveLocationInput{
		Form: liveFormLocationMessage, Latitude: 1, Longitude: 2, Caption: "oi",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.GetLocationMessage()
	if m == nil || !m.GetIsLive() {
		t.Fatalf("esperava locationMessage com isLive: %+v", msg)
	}
	if m.GetComment() != "oi" {
		t.Errorf("a legenda vai em comment nessa forma")
	}
}

func TestBuildLiveLocation_FormaPadraoELiveLocationMessage(t *testing.T) {
	msg, err := buildLiveLocation(liveLocationInput{Latitude: 1, Longitude: 2}, nil)
	if err != nil || msg.GetLiveLocationMessage() == nil {
		t.Errorf("sem Form, a forma de partida é liveLocationMessage: %v %v", msg, err)
	}
}

func TestBuildLiveLocation_Validacao(t *testing.T) {
	cases := []struct {
		name string
		in   liveLocationInput
	}{
		{"latitude acima de 90", liveLocationInput{Latitude: 91}},
		{"latitude abaixo de -90", liveLocationInput{Latitude: -91}},
		{"longitude acima de 180", liveLocationInput{Longitude: 181}},
		{"longitude abaixo de -180", liveLocationInput{Longitude: -181}},
		{"sequência negativa", liveLocationInput{Sequence: -1}},
		{"forma desconhecida", liveLocationInput{Form: "xpto"}},
	}
	for _, c := range cases {
		if _, err := buildLiveLocation(c.in, nil); err == nil {
			t.Errorf("%s: esperava erro", c.name)
		}
	}
}

func TestLiveLocationDuration(t *testing.T) {
	cases := []struct {
		seconds int
		want    time.Duration
		wantErr bool
	}{
		{900, 15 * time.Minute, false},
		{3600, time.Hour, false},
		{28800, 8 * time.Hour, false},
		{0, 0, true},
		{-5, 0, true},
		{28801, 0, true},
	}
	for _, c := range cases {
		got, err := liveLocationDuration(c.seconds)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%d s: veio %v (%v), esperava %v erro=%v", c.seconds, got, err, c.want, c.wantErr)
		}
	}
}

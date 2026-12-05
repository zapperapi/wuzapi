package main

import (
	"testing"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

func sampleEvent() eventInput {
	return eventInput{Name: "Churrasco", StartSeconds: 1_900_000_000}
}

func TestBuildEventMessage(t *testing.T) {
	in := eventInput{
		Name:         "Churrasco",
		Description:  "Traga uma bebida",
		StartSeconds: 1_900_000_000,
		EndSeconds:   1_900_007_200,
		Location:     "Casa da Ana",
	}
	msg, err := buildEventMessage(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	event := msg.GetEventMessage()
	if event == nil {
		t.Fatal("sem eventMessage")
	}
	if event.GetName() != "Churrasco" || event.GetDescription() != "Traga uma bebida" {
		t.Errorf("nome e descrição = %q, %q", event.GetName(), event.GetDescription())
	}
	if event.GetStartTime() != 1_900_000_000 || event.GetEndTime() != 1_900_007_200 {
		t.Errorf("datas = %d, %d", event.GetStartTime(), event.GetEndTime())
	}
	if event.GetLocation().GetName() != "Casa da Ana" {
		t.Errorf("local = %q", event.GetLocation().GetName())
	}
	if event.IsCanceled == nil || event.GetIsCanceled() {
		t.Error("isCanceled deve ir explícito e falso")
	}
}

func TestBuildEventMessage_SegredoDe32Bytes(t *testing.T) {
	msg, err := buildEventMessage(sampleEvent(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(msg.GetMessageContextInfo().GetMessageSecret()); got != 32 {
		t.Errorf("messageSecret com %d bytes, esperado 32", got)
	}
}

func TestBuildEventMessage_CamposOpcionaisFicamDeFora(t *testing.T) {
	msg, err := buildEventMessage(sampleEvent(), nil)
	if err != nil {
		t.Fatal(err)
	}
	event := msg.GetEventMessage()
	if event.Description != nil || event.EndTime != nil || event.Location != nil {
		t.Errorf("campos opcionais preenchidos: %+v", event)
	}
}

func TestBuildEventMessage_Contexto(t *testing.T) {
	ci := &waE2E.ContextInfo{Expiration: proto.Uint32(86400)}
	msg, err := buildEventMessage(sampleEvent(), ci)
	if err != nil {
		t.Fatal(err)
	}
	if msg.GetEventMessage().GetContextInfo().GetExpiration() != 86400 {
		t.Errorf("contextInfo = %+v", msg.GetEventMessage().GetContextInfo())
	}
}

func TestBuildEventMessage_Recusas(t *testing.T) {
	cases := map[string]eventInput{
		"sem nome":            {StartSeconds: 1_900_000_000},
		"sem início":          {Name: "x"},
		"fim antes do início": {Name: "x", StartSeconds: 1_900_000_000, EndSeconds: 1_899_999_999},
		"fim igual ao início": {Name: "x", StartSeconds: 1_900_000_000, EndSeconds: 1_900_000_000},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := buildEventMessage(in, nil); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}

func TestDecodeEventResponse(t *testing.T) {
	cases := map[waE2E.EventResponseMessage_EventResponseType]string{
		waE2E.EventResponseMessage_GOING:     "going",
		waE2E.EventResponseMessage_NOT_GOING: "not_going",
		waE2E.EventResponseMessage_MAYBE:     "maybe",
	}
	for kind, want := range cases {
		plain, err := proto.Marshal(&waE2E.EventResponseMessage{Response: kind.Enum()})
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeEventResponse(plain)
		if err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		if got != want {
			t.Errorf("resposta = %q, esperado %q", got, want)
		}
	}
}

func TestDecodeEventResponse_Recusas(t *testing.T) {
	unknown, _ := proto.Marshal(&waE2E.EventResponseMessage{Response: waE2E.EventResponseMessage_UNKNOWN.Enum()})
	if _, err := decodeEventResponse(unknown); err == nil {
		t.Error("resposta desconhecida deveria falhar")
	}
	if _, err := decodeEventResponse([]byte{0xff, 0xff, 0xff}); err == nil {
		t.Error("protobuf inválido deveria falhar")
	}
}

func TestEventResponsePayload(t *testing.T) {
	got := eventResponsePayload("EVT1", "going")
	if got["eventId"] != "EVT1" || got["response"] != "going" {
		t.Errorf("payload = %+v", got)
	}
}

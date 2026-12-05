package main

import (
	"strings"
	"testing"

	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/types"
	"github.com/polymorfa/hypermeow/types/events"
)

// Spec 033, US5: etiquetas de conta Business, escritas por app-state na
// coleção `regular`.

func TestBuildLabelEditPatch(t *testing.T) {
	patch, err := buildLabelEditPatch(labelEditInput{ID: "7", Name: "Cliente VIP", Color: 3})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if patch.Type != appstate.WAPatchRegular {
		t.Errorf("coleção = %s, esperado regular", patch.Type)
	}
	if len(patch.Mutations) != 1 {
		t.Fatalf("mutações = %d", len(patch.Mutations))
	}
	m := patch.Mutations[0]
	if len(m.Index) != 2 || m.Index[0] != appstate.IndexLabelEdit || m.Index[1] != "7" {
		t.Errorf("índice = %v", m.Index)
	}
	action := m.Value.GetLabelEditAction()
	if action.GetName() != "Cliente VIP" || action.GetColor() != 3 || action.GetDeleted() {
		t.Errorf("ação = %v", action)
	}
}

func TestBuildLabelEditPatch_Apagar(t *testing.T) {
	patch, err := buildLabelEditPatch(labelEditInput{ID: "7", Name: "Cliente VIP", Color: 3, Deleted: true})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if !patch.Mutations[0].Value.GetLabelEditAction().GetDeleted() {
		t.Error("a etiqueta deveria sair como apagada")
	}
	// Apagar não exige nome nem cor válidos.
	if _, err := buildLabelEditPatch(labelEditInput{ID: "7", Deleted: true}); err != nil {
		t.Errorf("apagar só com o id deve passar: %v", err)
	}
}

func TestBuildLabelEditPatch_Recusas(t *testing.T) {
	cases := map[string]labelEditInput{
		"sem id":             {Name: "x", Color: 1},
		"id não numérico":    {ID: "abc", Name: "x", Color: 1},
		"sem nome":           {ID: "1", Name: "  ", Color: 1},
		"nome com 101":       {ID: "1", Name: strings.Repeat("a", 101), Color: 1},
		"cor zero":           {ID: "1", Name: "x", Color: 0},
		"cor reservada 10":   {ID: "1", Name: "x", Color: 10},
		"cor acima da faixa": {ID: "1", Name: "x", Color: 22},
		"cor negativa":       {ID: "1", Name: "x", Color: -1},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := buildLabelEditPatch(in); err == nil {
				t.Error("esperava erro")
			}
		})
	}
	if _, err := buildLabelEditPatch(labelEditInput{ID: "1", Name: strings.Repeat("a", 100), Color: 21}); err != nil {
		t.Errorf("nome de 100 e cor 21 devem passar: %v", err)
	}
	if _, err := buildLabelEditPatch(labelEditInput{ID: "1", Name: "x", Color: 11}); err != nil {
		t.Errorf("cor 11 deve passar: %v", err)
	}
}

func TestBuildLabelChatPatch(t *testing.T) {
	chat := types.NewJID("5511999990000", types.DefaultUserServer)
	patch, err := buildLabelChatPatch(chat, "7", true)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if patch.Type != appstate.WAPatchRegular {
		t.Errorf("coleção = %s", patch.Type)
	}
	m := patch.Mutations[0]
	if len(m.Index) != 3 || m.Index[0] != appstate.IndexLabelAssociationChat || m.Index[1] != "7" || m.Index[2] != chat.String() {
		t.Errorf("índice = %v", m.Index)
	}
	if !m.Value.GetLabelAssociationAction().GetLabeled() {
		t.Error("labeled deveria ser true")
	}

	patch, _ = buildLabelChatPatch(chat, "7", false)
	if patch.Mutations[0].Value.GetLabelAssociationAction().GetLabeled() {
		t.Error("labeled deveria ser false")
	}
	if _, err := buildLabelChatPatch(chat, "", true); err == nil {
		t.Error("sem id da etiqueta deve falhar")
	}
	if _, err := buildLabelChatPatch(types.EmptyJID, "7", true); err == nil {
		t.Error("sem conversa deve falhar")
	}
}

func TestIsBusinessDevice(t *testing.T) {
	for _, c := range []struct {
		platform, business string
		want               bool
	}{
		{"smba", "", true},
		{"smbi", "", true},
		{"android", "Loja do Zé", true},
		{"android", "", false},
		{"iphone", "", false},
		{"", "", false},
	} {
		if got := isBusinessDevice(c.platform, c.business); got != c.want {
			t.Errorf("isBusinessDevice(%q, %q) = %v", c.platform, c.business, got)
		}
	}
}

func TestMarkFullSync(t *testing.T) {
	post := map[string]interface{}{}
	markFullSync(post, &events.LabelEdit{FromFullSync: true})
	if post["fromFullSync"] != true {
		t.Errorf("evento de sincronização completa deve sair com fromFullSync: %v", post)
	}

	post = map[string]interface{}{}
	markFullSync(post, &events.LabelAssociationChat{})
	if _, ok := post["fromFullSync"]; ok {
		t.Error("mudança ao vivo não leva fromFullSync")
	}
}

func TestShouldPublishAppStateSyncComplete(t *testing.T) {
	if !publishAppStateSyncComplete(&events.AppStateSyncComplete{Name: appstate.WAPatchRegular}) {
		t.Error("a coleção regular deve ser publicada")
	}
	if publishAppStateSyncComplete(&events.AppStateSyncComplete{Name: appstate.WAPatchCriticalBlock}) {
		t.Error("as outras coleções não vão ao webhook")
	}
}

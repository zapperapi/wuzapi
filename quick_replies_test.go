package main

import (
	"strings"
	"testing"

	"github.com/polymorfa/hypermeow/appstate"
)

// Spec 033, US5: respostas rápidas de conta Business.

func TestBuildQuickReplyPatch(t *testing.T) {
	patch, err := buildQuickReplyPatch(quickReplyInput{
		ID: "3", Shortcut: "ola", Message: "Olá, tudo bem?", Keywords: []string{" saudação ", "oi"},
	})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if patch.Type != appstate.WAPatchRegular {
		t.Errorf("coleção = %s", patch.Type)
	}
	m := patch.Mutations[0]
	if len(m.Index) != 2 || m.Index[0] != appstate.IndexQuickReply || m.Index[1] != "3" {
		t.Errorf("índice = %v", m.Index)
	}
	action := m.Value.GetQuickReplyAction()
	if action.GetShortcut() != "ola" || action.GetMessage() != "Olá, tudo bem?" || action.GetDeleted() {
		t.Errorf("ação = %v", action)
	}
	if kw := action.GetKeywords(); len(kw) != 2 || kw[0] != "saudação" || kw[1] != "oi" {
		t.Errorf("palavras-chave = %v", kw)
	}
}

func TestBuildQuickReplyPatch_Apagar(t *testing.T) {
	patch, err := buildQuickReplyPatch(quickReplyInput{ID: "3", Deleted: true})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	action := patch.Mutations[0].Value.GetQuickReplyAction()
	if !action.GetDeleted() || action.GetShortcut() != "" || action.GetMessage() != "" {
		t.Errorf("a remoção deve sair como túmulo: %v", action)
	}
}

func TestBuildQuickReplyPatch_Recusas(t *testing.T) {
	ok := quickReplyInput{ID: "3", Shortcut: "ola", Message: "texto"}
	cases := map[string]func(in *quickReplyInput){
		"sem id":             func(in *quickReplyInput) { in.ID = "" },
		"sem atalho":         func(in *quickReplyInput) { in.Shortcut = "" },
		"atalho com 26":      func(in *quickReplyInput) { in.Shortcut = strings.Repeat("a", 26) },
		"atalho com espaço":  func(in *quickReplyInput) { in.Shortcut = "ola mundo" },
		"atalho com símbolo": func(in *quickReplyInput) { in.Shortcut = "ola!" },
		"sem texto":          func(in *quickReplyInput) { in.Message = "  " },
		"texto com 4097":     func(in *quickReplyInput) { in.Message = strings.Repeat("a", 4097) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := ok
			mutate(&in)
			if _, err := buildQuickReplyPatch(in); err == nil {
				t.Error("esperava erro")
			}
		})
	}
	for name, mutate := range map[string]func(in *quickReplyInput){
		"atalho com 25":     func(in *quickReplyInput) { in.Shortcut = strings.Repeat("a", 25) },
		"texto com 4096":    func(in *quickReplyInput) { in.Message = strings.Repeat("a", 4096) },
		"atalho com acento": func(in *quickReplyInput) { in.Shortcut = "saudação" },
	} {
		t.Run(name, func(t *testing.T) {
			in := ok
			mutate(&in)
			if _, err := buildQuickReplyPatch(in); err != nil {
				t.Errorf("deveria passar: %v", err)
			}
		})
	}
}

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/types"
)

// Spec 033, US6: dados da conta (username, nome, link de QR, privacidade dos
// status e timer padrão de mensagens temporárias).

func TestParseResolveUsername(t *testing.T) {
	cases := []struct {
		name, in, key, wantUser, wantKey string
		wantErr                          bool
	}{
		{name: "simples", in: "maria", wantUser: "maria"},
		{name: "com arroba", in: "@maria.silva", wantUser: "maria.silva"},
		{name: "com espaços", in: "  @abc  ", wantUser: "abc"},
		{name: "com chave", in: "maria", key: "0042", wantUser: "maria", wantKey: "0042"},
		{name: "35 caracteres", in: strings.Repeat("a", 35), wantUser: strings.Repeat("a", 35)},
		{name: "2 caracteres", in: "ab", wantErr: true},
		{name: "36 caracteres", in: strings.Repeat("a", 36), wantErr: true},
		{name: "vazio", in: "", wantErr: true},
		{name: "só arroba", in: "@", wantErr: true},
		{name: "chave curta", in: "maria", key: "123", wantErr: true},
		{name: "chave com letra", in: "maria", key: "12a4", wantErr: true},
		{name: "chave longa", in: "maria", key: "12345", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			user, key, err := parseResolveUsername(c.in, c.key)
			if c.wantErr {
				if err == nil {
					t.Fatal("esperava erro")
				}
				return
			}
			if err != nil {
				t.Fatalf("erro inesperado: %v", err)
			}
			if user != c.wantUser || key != c.wantKey {
				t.Errorf("= (%q, %q), esperado (%q, %q)", user, key, c.wantUser, c.wantKey)
			}
		})
	}
}

func TestResolveUsernamePayload(t *testing.T) {
	lid := types.NewJID("98765432101234", types.HiddenUserServer)
	phone := types.NewJID("5512991982175", types.DefaultUserServer)

	got := resolveUsernamePayload(types.UsernameResolution{LID: lid, Username: "maria"}, phone)
	if got["KeyRequired"] != false || got["LID"] != lid.String() || got["JID"] != lid.String() ||
		got["Phone"] != "5512991982175" || got["Username"] != "maria" {
		t.Errorf("com telefone = %v", got)
	}

	got = resolveUsernamePayload(types.UsernameResolution{LID: lid}, types.EmptyJID)
	if got["Phone"] != "" {
		t.Errorf("sem telefone, Phone deve ser vazio: %v", got)
	}

	got = resolveUsernamePayload(types.UsernameResolution{KeyRequired: true}, types.EmptyJID)
	if got["KeyRequired"] != true || got["LID"] != "" || got["JID"] != "" {
		t.Errorf("chave exigida = %v", got)
	}
}

func TestParsePushName(t *testing.T) {
	if name, err := parsePushName("  Loja Maria  "); err != nil || name != "Loja Maria" {
		t.Errorf("= (%q, %v)", name, err)
	}
	if _, err := parsePushName(strings.Repeat("ã", 25)); err != nil {
		t.Errorf("25 caracteres devem passar: %v", err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("a", 26), strings.Repeat("ã", 26)} {
		if _, err := parsePushName(bad); err == nil {
			t.Errorf("%q foi aceito", bad)
		}
	}
}

func TestBuildPushNamePatch(t *testing.T) {
	patch := buildPushNamePatch("Loja Maria")
	if patch.Type != appstate.WAPatchCriticalBlock {
		t.Errorf("coleção = %s, esperado critical_block", patch.Type)
	}
	if len(patch.Mutations) != 1 {
		t.Fatalf("mutações = %d", len(patch.Mutations))
	}
	if got := patch.Mutations[0].Value.GetPushNameSetting().GetName(); got != "Loja Maria" {
		t.Errorf("nome = %q", got)
	}
}

func TestParseContactQRRevoke(t *testing.T) {
	for in, want := range map[string]bool{"": false, "false": false, "true": true, "TRUE": true, " true ": true} {
		got, err := parseContactQRRevoke(in)
		if err != nil || got != want {
			t.Errorf("%q = (%v, %v), esperado %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"1", "sim", "yes"} {
		if _, err := parseContactQRRevoke(bad); err == nil {
			t.Errorf("%q foi aceito", bad)
		}
	}
}

func TestStatusPrivacyPayload(t *testing.T) {
	a := types.NewJID("5512991982175", types.DefaultUserServer)
	b := types.NewJID("98765432101234", types.HiddenUserServer)

	audience, contacts, err := statusPrivacyPayload([]types.StatusPrivacy{{Type: types.StatusPrivacyTypeContacts, IsDefault: true}})
	if err != nil || audience != "contacts" || len(contacts) != 0 || contacts == nil {
		t.Errorf("contacts = (%q, %v, %v)", audience, contacts, err)
	}

	audience, contacts, err = statusPrivacyPayload([]types.StatusPrivacy{
		{Type: types.StatusPrivacyTypeContacts},
		{Type: types.StatusPrivacyTypeBlacklist, List: []types.JID{a, b}, IsDefault: true},
	})
	if err != nil || audience != "contacts_except" || len(contacts) != 2 || contacts[0] != a.String() || contacts[1] != b.String() {
		t.Errorf("padrão marcado = (%q, %v, %v)", audience, contacts, err)
	}

	audience, contacts, err = statusPrivacyPayload([]types.StatusPrivacy{{Type: types.StatusPrivacyTypeWhitelist, List: []types.JID{a}}})
	if err != nil || audience != "only_share_with" || len(contacts) != 1 {
		t.Errorf("whitelist sem padrão marcado usa o primeiro = (%q, %v, %v)", audience, contacts, err)
	}

	audience, _, err = statusPrivacyPayload([]types.StatusPrivacy{{Type: "close_friends", IsDefault: true}})
	if err != nil || audience != "close_friends" {
		t.Errorf("close_friends = (%q, %v)", audience, err)
	}

	if _, _, err := statusPrivacyPayload(nil); err == nil {
		t.Error("lista vazia deve falhar")
	}
	if _, _, err := statusPrivacyPayload([]types.StatusPrivacy{{Type: "outra", IsDefault: true}}); err == nil {
		t.Error("tipo desconhecido deve falhar")
	}
}

func TestParseDisappearingDuration(t *testing.T) {
	for in, want := range map[int64]time.Duration{
		0:       0,
		86400:   24 * time.Hour,
		604800:  7 * 24 * time.Hour,
		7776000: 90 * 24 * time.Hour,
	} {
		got, err := parseDisappearingDuration(in)
		if err != nil || got != want {
			t.Errorf("%d = (%v, %v), esperado %v", in, got, err, want)
		}
	}
	for _, bad := range []int64{-1, 1, 3600, 2592000, 31536000} {
		if _, err := parseDisappearingDuration(bad); err == nil {
			t.Errorf("%d foi aceito", bad)
		}
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

// Feature 035 (research R4): logger da biblioteca com instância e redação.

func decodeLogLines(t *testing.T, buf *bytes.Buffer) []map[string]interface{} {
	t.Helper()
	var lines []map[string]interface{}
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("linha de log não é JSON: %q", raw)
		}
		lines = append(lines, line)
	}
	return lines
}

func TestRedactWhatsAppText(t *testing.T) {
	cases := map[string]string{
		"5511999998888@s.whatsapp.net":            "***",
		"123456789:12@s.whatsapp.net":             "***",
		"987654321@lid":                           "***",
		"grupo 120363012345678901@g.us":           "grupo ***",
		"tel 5511999998888 ok":                    "tel *** ok",
		"biz vname fetch error":                   "biz vname fetch error",
		"código 1234567":                          "código 1234567",
		"<iq to='s.whatsapp.net' id='3EB0ABCD'/>": "<iq to='s.whatsapp.net' id='3EB0ABCD'/>",
	}
	for input, want := range cases {
		if got := redactWhatsAppText(input); got != want {
			t.Errorf("redactWhatsAppText(%q) = %q; want %q", input, got, want)
		}
	}
}

func TestParseWALogLevel(t *testing.T) {
	cases := map[string]zerolog.Level{
		"":      zerolog.WarnLevel,
		"warn":  zerolog.WarnLevel,
		"debug": zerolog.DebugLevel,
		"INFO":  zerolog.InfoLevel,
		"error": zerolog.ErrorLevel,
		"xyz":   zerolog.WarnLevel,
	}
	for input, want := range cases {
		if got := parseWALogLevel(input); got != want {
			t.Errorf("parseWALogLevel(%q) = %s; want %s", input, got, want)
		}
	}
}

func TestWALoggerFiltersAndIdentifiesInstance(t *testing.T) {
	var buf bytes.Buffer
	l := &waZeroLogger{
		logger:     zerolog.New(&buf).Level(zerolog.DebugLevel),
		instanceID: "inst_abc",
		module:     "Client",
		minLevel:   zerolog.WarnLevel,
	}

	l.Infof("Successfully authenticated")
	l.Debugf("Sending %s", "iq")
	l.Warnf("Got %d/%s connect failure, assuming automatic reconnect will handle it", 500, "biz vname fetch error")
	l.Sub("Recv").Errorf("Unknown stream error from 5511999998888@s.whatsapp.net")

	lines := decodeLogLines(t, &buf)
	if len(lines) != 2 {
		t.Fatalf("linhas = %d; want 2 (info e debug filtrados): %s", len(lines), buf.String())
	}
	if lines[0]["instanceId"] != "inst_abc" || lines[0]["module"] != "Client" || lines[0]["level"] != "warn" {
		t.Errorf("linha warn sem instância ou módulo: %v", lines[0])
	}
	if !strings.Contains(lines[0]["message"].(string), "500/biz vname fetch error") {
		t.Errorf("mensagem da recusa perdida: %v", lines[0]["message"])
	}
	if lines[1]["instanceId"] != "inst_abc" || lines[1]["module"] != "Client/Recv" {
		t.Errorf("Sub não preservou a instância: %v", lines[1])
	}
	if strings.Contains(buf.String(), "5511999998888") {
		t.Errorf("telefone vazou no log: %s", buf.String())
	}
}

func TestNewWALoggerUsesEnvLevel(t *testing.T) {
	t.Setenv("WUZAPI_WA_LOG_LEVEL", "debug")
	if l := newWALogger("inst_x").(*waZeroLogger); l.minLevel != zerolog.DebugLevel {
		t.Errorf("minLevel = %s; want debug", l.minLevel)
	}
	t.Setenv("WUZAPI_WA_LOG_LEVEL", "")
	if l := newWALogger("inst_x").(*waZeroLogger); l.minLevel != zerolog.WarnLevel {
		t.Errorf("minLevel padrão = %s; want warn", l.minLevel)
	}
}

func TestConfigureConnectionLoggerLevel(t *testing.T) {
	saved := connectionLogger
	t.Cleanup(func() { connectionLogger = saved })

	cases := map[zerolog.Level]zerolog.Level{
		zerolog.ErrorLevel: zerolog.WarnLevel,
		zerolog.WarnLevel:  zerolog.WarnLevel,
		zerolog.InfoLevel:  zerolog.InfoLevel,
		zerolog.DebugLevel: zerolog.DebugLevel,
	}
	for global, want := range cases {
		configureConnectionLogger(zerolog.New(&bytes.Buffer{}).Level(global), global)
		if got := connectionLogger.GetLevel(); got != want {
			t.Errorf("global %s: connectionLogger = %s; want %s", global, got, want)
		}
	}
}

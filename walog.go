package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	waLog "github.com/polymorfa/hypermeow/util/log"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Logs de conexão (feature 035, research R4).
//
// Em produção o nível geral é error, e com ele as quedas de sessão sumiam do
// log: as linhas de conexão eram info, e o cliente da biblioteca era criado
// com logger nil. O connectionLogger usa a mesma saída do logger global com
// nível min(WUZAPI_LOG_LEVEL, warn), então as linhas de conexão e os avisos da
// biblioteca aparecem com qualquer nível geral, sem trazer junto as mensagens
// rotineiras de info.

// connectionLogger é configurado em main() logo depois do logger global.
var connectionLogger = log.Logger

// configureConnectionLogger deriva o connectionLogger do logger global.
func configureConnectionLogger(base zerolog.Logger, globalLevel zerolog.Level) {
	level := globalLevel
	if zerolog.WarnLevel < level {
		level = zerolog.WarnLevel
	}
	connectionLogger = base.Level(level)
}

// parseWALogLevel interpreta WUZAPI_WA_LOG_LEVEL, o nível mínimo das mensagens
// da biblioteca (debug, info, warn, error). Padrão: warn.
func parseWALogLevel(s string) zerolog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return zerolog.DebugLevel
	case "info":
		return zerolog.InfoLevel
	case "error":
		return zerolog.ErrorLevel
	default:
		return zerolog.WarnLevel
	}
}

var (
	whatsappJIDPattern = regexp.MustCompile(`[\w.:+-]*@(?:s\.whatsapp\.net|lid|g\.us|c\.us|broadcast|newsletter|hosted\.lid|hosted)\b`)
	longDigitsPattern  = regexp.MustCompile(`\d{8,}`)
)

// redactWhatsAppText troca JIDs e sequências de 8 ou mais dígitos por ***,
// porque as mensagens da biblioteca e do servidor do WhatsApp podem trazer o
// telefone da instância ou de contatos. A mesma regra vale para o log e para o
// campo Message dos eventos enviados ao manager.
func redactWhatsAppText(text string) string {
	text = whatsappJIDPattern.ReplaceAllString(text, "***")
	return longDigitsPattern.ReplaceAllString(text, "***")
}

// waZeroLogger adapta o connectionLogger à interface de log da biblioteca,
// identificando a instância em cada linha.
type waZeroLogger struct {
	logger     zerolog.Logger
	instanceID string
	module     string
	minLevel   zerolog.Level
}

var _ waLog.Logger = (*waZeroLogger)(nil)

// newWALogger cria o logger da biblioteca para uma instância.
func newWALogger(instanceID string) waLog.Logger {
	return &waZeroLogger{
		logger:     connectionLogger,
		instanceID: instanceID,
		module:     "Client",
		minLevel:   parseWALogLevel(os.Getenv("WUZAPI_WA_LOG_LEVEL")),
	}
}

func (l *waZeroLogger) emit(level zerolog.Level, msg string, args []any) {
	if level < l.minLevel {
		return
	}
	l.logger.WithLevel(level).
		Str("instanceId", l.instanceID).
		Str("module", l.module).
		Msg(redactWhatsAppText(fmt.Sprintf(msg, args...)))
}

func (l *waZeroLogger) Errorf(msg string, args ...any) { l.emit(zerolog.ErrorLevel, msg, args) }
func (l *waZeroLogger) Warnf(msg string, args ...any)  { l.emit(zerolog.WarnLevel, msg, args) }
func (l *waZeroLogger) Infof(msg string, args ...any)  { l.emit(zerolog.InfoLevel, msg, args) }
func (l *waZeroLogger) Debugf(msg string, args ...any) { l.emit(zerolog.DebugLevel, msg, args) }

func (l *waZeroLogger) Sub(module string) waLog.Logger {
	return &waZeroLogger{
		logger:     l.logger,
		instanceID: l.instanceID,
		module:     l.module + "/" + module,
		minLevel:   l.minLevel,
	}
}

// logConnectionEvent escreve a linha de log de um evento de conexão, em warn,
// pelo connectionLogger.
func logConnectionEvent(instanceID, eventType string, fields map[string]interface{}) {
	evt := connectionLogger.Warn().Str("instanceId", instanceID).Str("type", eventType)
	for key, value := range fields {
		if s, ok := value.(string); ok {
			evt = evt.Str(key, redactWhatsAppText(s))
			continue
		}
		evt = evt.Interface(key, value)
	}
	evt.Msg("Connection event")
}

package network

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
)

// Detailed protocol diagnostics are opt-in and may contain player IDs/refs.
var debug atomic.Bool

func SetDebug(enabled bool) { debug.Store(enabled) }

func safeLogText(s string) string {
	var b strings.Builder
	for i, r := range []rune(s) {
		if i == 4096 {
			b.WriteString(" [truncated]")
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func printf(format string, v ...interface{}) {
	if debug.Load() {
		log.Print(safeLogText(strings.TrimSuffix(fmt.Sprintf(format, v...), "\n")))
	}
}

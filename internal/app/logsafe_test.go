// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// User or IdP controlled values must not be able to forge log lines (CodeQL go/log-injection).
func TestLogfNeutralizesControlChars(t *testing.T) {
	var b bytes.Buffer
	a := &App{logger: log.New(&b, "", 0)}
	a.logf("config: saved by %s", "eve\nauth: denied reason=fake user=\"admin\"\r\x1b[2J\u2028x")
	out := b.String()
	if strings.Count(out, "\n") != 1 || strings.ContainsAny(out, "\r\x1b\u2028") {
		t.Fatalf("control characters reached the log: %q", out)
	}
	if !strings.Contains(out, "eve_auth: denied") {
		t.Fatalf("unexpected output: %q", out)
	}
}

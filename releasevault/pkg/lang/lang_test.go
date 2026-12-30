package lang

import "testing"

func TestEnglish(t *testing.T) {
	for in, want := range map[string]string{
		"keine aktive WebSocket-Verbindung":                         "no active WebSocket connection",
		"Ungültiger Deploy-Pfad: /x":                                "Invalid deploy path: /x",
		"Ungültiger Deploy-Pfad: keine aktive WebSocket-Verbindung": "Invalid deploy path: no active WebSocket connection",
		"something else":                                            "something else",
		"":                                                          "",
	} {
		if got := English(in); got != want {
			t.Errorf("English(%q) = %q, want %q", in, got, want)
		}
	}
}

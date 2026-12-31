package deserialization

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestGenerateJavaGadgetLengthByte(t *testing.T) {
	longCmd := strings.Repeat("a", 128)

	t.Run("jdk7u21 single length byte before CAFEBABE", func(t *testing.T) {
		for _, cmd := range []string{"", "id", "wget http://example.com"} {
			raw := []byte(GenerateJavaGadget("jdk7u21", cmd, "raw"))
			marker := []byte{0x00, 0x00, 0x06, byte(len(cmd) + 131), 0xCA, 0xFE, 0xBA, 0xBE}
			if !bytes.Contains(raw, marker) {
				t.Errorf("jdk7u21(%q): expected marker %x before CAFEBABE", cmd, marker)
			}
		}
	})

	t.Run("jdk8u20 single length byte before CAFEBABE", func(t *testing.T) {
		for _, cmd := range []string{"", "id", "wget http://example.com"} {
			raw := []byte(GenerateJavaGadget("jdk8u20", cmd, "raw"))
			marker := []byte{0x00, 0x00, 0x06, byte(len(cmd) + 147), 0xCA, 0xFE, 0xBA, 0xBE}
			if !bytes.Contains(raw, marker) {
				t.Errorf("jdk8u20(%q): expected marker %x before CAFEBABE", cmd, marker)
			}
		}
	})

	t.Run("commons-collections4.0 single length byte", func(t *testing.T) {
		for _, cmd := range []string{"", "id", longCmd} {
			raw := []byte(GenerateJavaGadget("commons-collections4.0", cmd, "raw"))
			marker := append([]byte{0x01, 0x00, byte(len(cmd))}, []byte(cmd)...)
			if !bytes.Contains(raw, marker) {
				t.Errorf("commons-collections4.0(len=%d): expected single length byte 0x%02x before command", len(cmd), byte(len(cmd)))
			}
		}
	})

	t.Run("commons-collections3.1 single length byte", func(t *testing.T) {
		for _, cmd := range []string{"", "id", longCmd} {
			raw := []byte(GenerateJavaGadget("commons-collections3.1", cmd, "raw"))
			marker := append([]byte{0x74, 0x00, byte(len(cmd))}, []byte(cmd)...)
			if !bytes.Contains(raw, marker) {
				t.Errorf("commons-collections3.1(len=%d): expected single length byte 0x%02x before command", len(cmd), byte(len(cmd)))
			}
		}
	})

	t.Run("groovy1 single length byte", func(t *testing.T) {
		for _, cmd := range []string{"", "id", longCmd} {
			raw := []byte(GenerateJavaGadget("groovy1", cmd, "raw"))
			marker := append([]byte{0x74, 0x00, byte(len(cmd))}, []byte(cmd)...)
			if !bytes.Contains(raw, marker) {
				t.Errorf("groovy1(len=%d): expected single length byte 0x%02x before command", len(cmd), byte(len(cmd)))
			}
		}
	})

	t.Run("dns single length byte for hostname and URL", func(t *testing.T) {
		longHost := strings.Repeat("a", 128) + ".com"
		longURL := "http://" + longHost
		cases := []struct {
			rawURL   string
			hostname string
		}{
			{"", ""},
			{"http://example.com", "example.com"},
			{longURL, longHost},
		}
		for _, tc := range cases {
			raw := []byte(GenerateJavaGadget("dns", tc.rawURL, "raw"))
			hostPrefix, _ := hex.DecodeString("FFFFFFFFFFFFFFFF7400")
			hostMarker := append(hostPrefix, byte(len(tc.hostname)))
			hostMarker = append(hostMarker, []byte(tc.hostname)...)
			if !bytes.Contains(raw, hostMarker) {
				t.Errorf("dns(%q): expected single length byte 0x%02x before hostname", tc.rawURL, byte(len(tc.hostname)))
			}

			urlPrefix, _ := hex.DecodeString("70787400")
			urlMarker := append(urlPrefix, byte(len(tc.rawURL)))
			urlMarker = append(urlMarker, []byte(tc.rawURL)...)
			if !bytes.Contains(raw, urlMarker) {
				t.Errorf("dns(%q): expected single length byte 0x%02x before URL", tc.rawURL, byte(len(tc.rawURL)))
			}
		}
	})
}

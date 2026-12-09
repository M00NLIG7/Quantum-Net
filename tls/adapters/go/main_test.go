package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The published schema owns the version; changing the implementation constant
// must not silently change the request fixture with it.
func requestFixture(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "schemas", "tls-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err = json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	definition := schema["definitions"].(map[string]any)["adapter_request"].(map[string]any)
	version := definition["properties"].(map[string]any)["schema"].(map[string]any)["const"].(string)
	return map[string]any{"schema": version, "run_id": strings.Repeat("1", 32), "case_id": "go-to-go-hybrid", "trial": 1,
		"role": "client", "host": "127.0.0.1", "port": 18443, "groups": []int{4588}, "initial_share": "default",
		"server_name": "server.pilot.invalid", "deadline_ms": 10000, "connections": 1, "mss": nil}
}

func parseFixture(t *testing.T, data []byte) (request, error) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "request-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err = file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = previous }()
	return readRequest("client")
}

func TestPublishedRequestAndMSSControl(t *testing.T) {
	fixture := requestFixture(t)
	fixture["mss"] = 512
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseFixture(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.MSS == nil || *parsed.MSS != 512 || parsed.Host != "127.0.0.1" || parsed.Connections != 1 {
		t.Fatalf("request changed during parsing: %+v", parsed)
	}
}

func TestInvalidControlsAreRejectedBeforeNetworking(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"version":         func(v map[string]any) { v["schema"] = "quantum-net.tls-adapter-request/v2" },
		"unknown field":   func(v map[string]any) { v["command"] = "$(id)" },
		"field case":      func(v map[string]any) { v["SCHEMA"] = v["schema"]; delete(v, "schema") },
		"public target":   func(v map[string]any) { v["host"] = "8.8.8.8" },
		"missing MSS":     func(v map[string]any) { delete(v, "mss") },
		"unsupported MSS": func(v map[string]any) { v["mss"] = 500 },
		"wrong role":      func(v map[string]any) { v["role"] = "server" },
		"unbounded trial": func(v map[string]any) { v["deadline_ms"] = 30001 },
		"initial share":   func(v map[string]any) { v["initial_share"] = "x25519_only" },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := requestFixture(t)
			change(fixture)
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = parseFixture(t, data); err == nil {
				t.Fatal("invalid control was accepted")
			}
		})
	}
}

func TestDuplicateRequestMemberIsRejected(t *testing.T) {
	data, err := json.Marshal(requestFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data[:len(data)-1], []byte(",\"mss\":512}")...)
	if _, err = parseFixture(t, data); err == nil {
		t.Fatal("duplicate control was accepted")
	}
}

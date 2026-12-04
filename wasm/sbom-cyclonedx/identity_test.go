package main_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
)

// Rampart docs/54 W7: the reader carries who made a component and where it is described, as the document states it,
// and leaves a key out when the document says nothing, so the host stores nothing rather than a guess. Both formats,
// nested components and the root included.
func TestCycloneDX_Wasm_ComponentIdentity(t *testing.T) {
	ctx := context.Background()
	wasmCode, err := os.ReadFile(compileWasm(t))
	if err != nil {
		t.Fatal(err)
	}
	byRef := func(t *testing.T, doc string) map[string]map[string]any {
		t.Helper()
		stdout, stderr, err := runWasm(ctx, t, wasmCode, []byte(doc), nil)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		out := map[string]map[string]any{}
		sc := bufio.NewScanner(bytes.NewReader(stdout))
		for sc.Scan() {
			var ev map[string]any
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Fatal(err)
			}
			if ev["type"] == "component" {
				out[ev["ref"].(string)] = ev
			}
		}
		return out
	}
	identityKeys := []string{"cpe", "supplier", "authors", "publisher", "copyright", "external_refs", "component_type"}
	wantFull := map[string]any{
		"cpe":            "cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*",
		"supplier":       "Acme Corp",
		"authors":        []any{"Old Style", "Jane Doe", "bob@acme.example"},
		"publisher":      "Acme Publishing",
		"copyright":      "Copyright 2026 Acme",
		"component_type": "framework",
		"external_refs": []any{
			map[string]any{"type": "vcs", "url": "https://git.acme.example/lib"},
			map[string]any{"type": "website", "url": "https://acme.example"},
		},
	}
	check := func(t *testing.T, label string, got map[string]any) {
		t.Helper()
		for k, want := range wantFull {
			g, _ := json.Marshal(got[k])
			w, _ := json.Marshal(want)
			if string(g) != string(w) {
				t.Errorf("%s: %s = %s, want %s", label, k, g, w)
			}
		}
	}
	absent := func(t *testing.T, label string, got map[string]any) {
		t.Helper()
		if got == nil {
			t.Fatalf("%s: component missing", label)
		}
		for _, k := range identityKeys {
			if _, ok := got[k]; ok {
				t.Errorf("%s: %s is %v, want it left out", label, k, got[k])
			}
		}
	}

	jsonDoc := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"component":{"bom-ref":"app","type":"application","name":"app","version":"2","supplier":{"name":"Acme Corp"}}},
	 "components":[
	  {"bom-ref":"full","type":"framework","name":"lib","version":"1.0","cpe":"cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*",
	   "supplier":{"name":"Acme Corp"},"author":"Old Style","authors":[{"name":"Jane Doe"},{"email":"bob@acme.example"},{}],
	   "publisher":"Acme Publishing","copyright":"Copyright 2026 Acme",
	   "externalReferences":[{"type":"vcs","url":"https://git.acme.example/lib"},{"type":"website","url":"https://acme.example"},{"type":"issue-tracker","url":""}],
	   "components":[{"bom-ref":"nested","name":"n","version":"1","cpe":"cpe:2.3:a:acme:n:1:*:*:*:*:*:*:*"}]},
	  {"bom-ref":"bare","name":"bare","version":"1"}]}`
	got := byRef(t, jsonDoc)
	check(t, "JSON", got["full"])
	absent(t, "JSON bare", got["bare"])
	if got["nested"]["cpe"] != "cpe:2.3:a:acme:n:1:*:*:*:*:*:*:*" {
		t.Errorf("JSON nested: cpe = %v", got["nested"]["cpe"])
	}
	if got["app"]["component_type"] != "application" || got["app"]["supplier"] != "Acme Corp" {
		t.Errorf("JSON root: %v", got["app"])
	}

	xmlDoc := `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
	  <metadata><component type="application" bom-ref="app"><name>app</name><version>2</version><supplier><name>Acme Corp</name></supplier></component></metadata>
	  <components>
	    <component type="framework" bom-ref="full"><name>lib</name><version>1.0</version>
	      <supplier><name>Acme Corp</name></supplier><author>Old Style</author>
	      <authors><author><name>Jane Doe</name></author><author><email>bob@acme.example</email></author></authors>
	      <publisher>Acme Publishing</publisher><copyright>Copyright 2026 Acme</copyright>
	      <cpe>cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*</cpe>
	      <externalReferences><reference type="vcs"><url>https://git.acme.example/lib</url></reference>
	        <reference type="website"><url>https://acme.example</url></reference><reference type="other"><url></url></reference></externalReferences>
	    </component>
	    <component bom-ref="bare"><name>bare</name><version>1</version></component>
	  </components></bom>`
	got = byRef(t, xmlDoc)
	check(t, "XML", got["full"])
	absent(t, "XML bare", got["bare"])
	if got["app"]["component_type"] != "application" || got["app"]["supplier"] != "Acme Corp" {
		t.Errorf("XML root: %v", got["app"])
	}
}
